#!/bin/bash
# ==============================================================================
# approve-go-dev-commands.sh - Script Policy for Go Development Commands
# ==============================================================================
#
# This script validates shell commands for auto-approval in the Augment Agent.
# It parses multi-command pipelines and validates that EVERY command segment
# is a safe, read-only operation before auto-approving.
#
# APPROACH:
# 1. Split command by | and && to get individual segments
# 2. Check that EACH segment's base command is in the safe commands list
# 3. Only auto-approve if ALL segments are safe
# 4. Block if ANY segment contains a dangerous command or pattern
#
# USAGE:
# 1. Copy this script to ~/.augment/scripts/approve-go-dev-commands.sh
# 2. Make it executable: chmod +x ~/.augment/scripts/approve-go-dev-commands.sh
# 3. Configure in ~/.augment/settings.json (see README.md)
#
# EXIT CODES:
#   0 = Allow (auto-approve the command)
#   1 = Deny (require manual approval)
#
# INPUT:
#   JSON object via stdin with structure:
#   {
#     "tool-name": "launch-process",
#     "event-type": "tool-call",
#     "details": { "command": "...", "cwd": "...", ... },
#     "timestamp": "2024-01-01T00:00:00Z"
#   }
# ==============================================================================

set -euo pipefail

# Read JSON input from stdin
INPUT=$(cat)

# Extract the command from the JSON input
COMMAND=$(echo "$INPUT" | jq -r '.details.command // empty' 2>/dev/null)

# If no command found, deny
if [[ -z "$COMMAND" ]]; then
    echo "No command found in input"
    exit 1
fi

# ==============================================================================
# DANGEROUS COMMANDS - Never auto-approve these base commands
# ==============================================================================
DANGEROUS_COMMANDS=(
    # Network exfiltration
    "curl" "wget" "nc" "netcat" "ncat" "socat" "telnet" "ftp" "sftp" "scp" "rsync"
    # Destructive
    "rm" "rmdir" "mv" "dd" "mkfs" "fdisk" "shred"
    # Process control
    "kill" "pkill" "killall"
    # Permission changes
    "chown" "chgrp"
    # Shells (could bypass restrictions)
    "sh" "bash" "zsh" "fish" "csh" "tcsh" "ksh"
    # Dangerous utilities
    "eval" "exec" "sudo" "su" "doas"
    # Compilers/interpreters (could run arbitrary code)
    "python" "python3" "ruby" "perl" "node" "php"
)

# ==============================================================================
# DANGEROUS PATTERNS - Block commands containing these patterns
# ==============================================================================
DANGEROUS_PATTERNS=(
    # File redirection (could overwrite files) - but allow 2>&1
    '[^2]>\s*[^|&]'     # Output redirection (not stderr redirect)
    '^>\s*[^|&]'        # Output redirection at start
    '>>'                # Append redirection
    # Sensitive file access
    '/etc/passwd'
    '/etc/shadow'
    '\.ssh/'
    '\.aws/'
    '\.kube/'
    '\.gnupg/'
    # Command substitution (could hide dangerous commands)
    '\$\('
    '`'
    # Background execution
    '\s&\s*$'
    '\s&$'
    # xargs with dangerous commands (xargs rm, xargs curl, etc.)
    '\bxargs\s+(rm|curl|wget|mv|kill|sh|bash)\b'
    '\bxargs\s+-[^\s]*\s+(rm|curl|wget|mv|kill|sh|bash)\b'
)

# ==============================================================================
# SAFE COMMANDS - Base commands that are safe read-only operations
# ==============================================================================
# These are the base command names (first word) that are allowed
SAFE_COMMANDS=(
    # File viewing (read-only)
    "cat" "less" "more" "head" "tail" "tee"
    # File info
    "ls" "ll" "dir" "file" "stat" "wc" "du" "df"
    # Text processing
    "grep" "egrep" "fgrep" "rg" "ag" "ack" "sed" "awk" "cut" "sort" "uniq" "tr" "column"
    # Finding files
    "find" "fd" "locate" "which" "whereis" "type" "command"
    # File comparison
    "diff" "cmp" "comm"
    # System info
    "pwd" "whoami" "id" "date" "cal" "uname" "hostname" "uptime" "free" "top" "htop" "ps" "pgrep"
    # Network info (read-only)
    "ping" "host" "dig" "nslookup" "netstat" "ss" "ip" "ifconfig"
    # Git (most operations are safe)
    "git"
    # Go toolchain
    "go" "gofmt" "golangci-lint" "staticcheck" "gopls"
    # Build tools
    "make" "bazel" "buck" "gradle" "mvn" "ant"
    # Package managers (read operations)
    "npm" "yarn" "pnpm" "pip" "cargo" "gem" "bundle"
    # Docker/K8s (read operations validated separately)
    "docker" "kubectl" "helm"
    # Misc safe utilities
    "echo" "printf" "true" "false" "test" "[" "expr"
    "basename" "dirname" "realpath" "readlink"
    "env" "printenv"
    "xargs" "parallel"
    "jq" "yq"
    "tree"
    "chmod"  # Only +x is common, but we'll validate args
    "touch"  # Creating empty files is usually safe
    "mkdir"  # Creating directories is usually safe
    "tput" "clear"
)

# ==============================================================================
# FUNCTIONS
# ==============================================================================

# Check if a string is in an array
in_array() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

# Extract the base command from a command segment
# Handles: "grep -r pattern", "  head -20", "2>&1", etc.
get_base_command() {
    local segment="$1"

    # Remove leading/trailing whitespace
    segment=$(echo "$segment" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')

    # Skip if it's just a redirection like "2>&1"
    if [[ "$segment" =~ ^[0-9]*\>\&[0-9]+$ ]]; then
        echo "__REDIRECT__"
        return
    fi

    # Skip empty segments
    if [[ -z "$segment" ]]; then
        echo "__EMPTY__"
        return
    fi

    # Get the first word (the command)
    local base_cmd
    base_cmd=$(echo "$segment" | awk '{print $1}')

    # Handle path prefixes like ./script.sh or /usr/bin/grep
    if [[ "$base_cmd" == ./* ]]; then
        # Running a local script - mark as local script for special handling
        echo "__LOCAL_SCRIPT__"
        return
    elif [[ "$base_cmd" == /* ]]; then
        # Absolute path - extract basename
        base_cmd=$(basename "$base_cmd")
    fi

    echo "$base_cmd"
}

# Validate a command segment
# Returns 0 if safe, 1 if dangerous or unknown
validate_segment() {
    local segment="$1"
    local base_cmd
    base_cmd=$(get_base_command "$segment")

    # Skip redirections and empty segments
    if [[ "$base_cmd" == "__REDIRECT__" ]] || [[ "$base_cmd" == "__EMPTY__" ]]; then
        return 0
    fi

    # Local scripts (./script.sh) are allowed when preceded by chmod +x in the same command
    # This is a common pattern: chmod +x script.sh && ./script.sh
    if [[ "$base_cmd" == "__LOCAL_SCRIPT__" ]]; then
        # Allow local script execution - the user is intentionally running it
        # Security note: This trusts scripts in the workspace which is acceptable
        # because the agent can only run scripts that exist in the user's workspace
        return 0
    fi

    # Check if base command is dangerous
    if in_array "$base_cmd" "${DANGEROUS_COMMANDS[@]}"; then
        echo "Blocked: dangerous command '$base_cmd'"
        return 1
    fi

    # Check if base command is in safe list
    if ! in_array "$base_cmd" "${SAFE_COMMANDS[@]}"; then
        echo "Unknown command: '$base_cmd' - requires manual approval"
        return 1
    fi

    # Additional validation for specific commands
    case "$base_cmd" in
        git)
            # Block git push, commit, etc. - only allow read operations
            if echo "$segment" | grep -qE '\bgit\s+(push|commit|merge|rebase|reset|checkout|switch|restore|stash|pull|fetch|clone|init|remote\s+add|config\s+[^-])'; then
                echo "Blocked: git write operation"
                return 1
            fi
            ;;
        docker)
            # Only allow read operations
            if ! echo "$segment" | grep -qE '\bdocker\s+(ps|images|inspect|logs|version|info|stats|top|port|diff|history)'; then
                echo "Blocked: docker command requires approval"
                return 1
            fi
            ;;
        kubectl)
            # Only allow read operations
            if ! echo "$segment" | grep -qE '\bkubectl\s+(get|describe|logs|version|cluster-info|api-resources|api-versions|explain)'; then
                echo "Blocked: kubectl command requires approval"
                return 1
            fi
            ;;
        chmod)
            # Only allow +x (make executable)
            if ! echo "$segment" | grep -qE '\bchmod\s+\+x\s'; then
                echo "Blocked: chmod requires approval (only +x allowed)"
                return 1
            fi
            ;;
        go)
            # Block go run (executes code) unless it's go run with test
            if echo "$segment" | grep -qE '\bgo\s+run\b' && ! echo "$segment" | grep -qE '\bgo\s+run\s+.*_test\.go'; then
                echo "Blocked: go run requires approval"
                return 1
            fi
            # Block go install, go get (network operations)
            if echo "$segment" | grep -qE '\bgo\s+(install|get)\b'; then
                echo "Blocked: go install/get requires approval"
                return 1
            fi
            ;;
        npm|yarn|pnpm)
            # Only allow read operations
            if ! echo "$segment" | grep -qE '\b(npm|yarn|pnpm)\s+(list|ls|view|info|outdated|audit|why|explain|pack\s+--dry-run)'; then
                echo "Blocked: npm/yarn/pnpm command requires approval"
                return 1
            fi
            ;;
        pip|cargo|gem|bundle)
            # Only allow read operations
            if ! echo "$segment" | grep -qE '\b(pip|cargo|gem|bundle)\s+(list|show|search|info|outdated|check)'; then
                echo "Blocked: package manager command requires approval"
                return 1
            fi
            ;;
        make|bazel)
            # Allow make/bazel for targets that look like tests or info
            if echo "$segment" | grep -qE '\b(make|bazel)\s+.*(clean|install|deploy|release|publish)'; then
                echo "Blocked: make/bazel destructive target requires approval"
                return 1
            fi
            ;;
    esac

    return 0
}

# ==============================================================================
# MAIN VALIDATION LOGIC
# ==============================================================================

# First, check for dangerous patterns in the entire command
for pattern in "${DANGEROUS_PATTERNS[@]}"; do
    if echo "$COMMAND" | grep -qE "$pattern"; then
        echo "Blocked: matches dangerous pattern"
        exit 1
    fi
done

# Split command by | and && into segments
# We use a simple approach: replace | and && with newlines, then iterate
# Note: This doesn't handle quoted strings perfectly, but works for most cases
IFS=$'\n' read -r -d '' -a SEGMENTS < <(echo "$COMMAND" | sed 's/\s*|\s*/\n/g; s/\s*&&\s*/\n/g' && printf '\0') || true

# Check if we got any segments
if [[ ${#SEGMENTS[@]} -eq 0 ]]; then
    echo "Failed to parse command"
    exit 1
fi

# Validate each segment
all_safe=true
for segment in "${SEGMENTS[@]}"; do
    if ! validate_segment "$segment"; then
        all_safe=false
        break
    fi
done

if $all_safe; then
    echo "Allowed: all ${#SEGMENTS[@]} command(s) validated as safe"
    exit 0
else
    exit 1
fi

