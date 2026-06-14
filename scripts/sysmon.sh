#!/bin/bash
set -e
set -u
set -o pipefail

SCRIPT_DIR=$(dirname "$0")
CONFIG_FILE="$SCRIPT_DIR/../config/sysmon.conf" # Fixed the quote!

#  Guard Clause: Check if file does NOT exist
if [ ! -f "$CONFIG_FILE" ]; then
    echo "Error: Configuration file missing at $CONFIG_FILE"
    exit 1
fi

#  Sourcing: Load the variables into environment memory
# (Research command: use 'source' or '.' followed by the file variable)
source "$CONFIG_FILE"

# Fix relative paths by anchoring them to the script's absolute home directory    
# Because LOG_FILE is defined as ../logs/sysmon.log, Bash takes your current location (the root folder), 
# goes up one level out of your project entirely, looks for a folder named logs, and writes the file there.
LOG_FILE="$SCRIPT_DIR/$LOG_FILE"
ALERT_LOG="$SCRIPT_DIR/$ALERT_LOG"

# ====================================================================
# MILESTONE 4: INPUT VALIDATION & SANITY CHECKS
# ====================================================================
# Define the logging function
log_message() {
    local SEVERITY=$1
    local MESSAGE=$2
    local TIMESTAMP=$(date "+%Y-%m-%d %H:%M:%S")
    
    # Print to the terminal screen AND append to the log file location
    echo "[${TIMESTAMP}] [${SEVERITY}] ${MESSAGE}" | tee -a "$LOG_FILE"
}

log_message "INFO" "Validating configuration parameters..."

# Regex pattern: ^ means start of line, [0-9]+ means one or more digits, $ means end of line
if [[ ! "$ALERT_THRESHOLD_MEM" =~ ^[0-9]+$ ]] || [[ ! "$ALERT_THRESHOLD_DISK" =~ ^[0-9]+$ ]]; then
    log_message "CRITICAL" "Configuration Error: Thresholds must be positive integers! Check your sysmon.conf file."
    exit 1
fi

# Sanity check bounds (Ensure percentages sit logically between 1 and 100)
if [ "$ALERT_THRESHOLD_MEM" -gt 100 ] || [ "$ALERT_THRESHOLD_DISK" -gt 100 ]; then
    log_message "CRITICAL" "Configuration Error: Threshold percentages cannot exceed 100%!"
    exit 1
fi

log_message "INFO" "Configuration validated successfully. Proceeding to metric extraction."

#  Output verification
echo "Successfully loaded disk threshold: $ALERT_THRESHOLD_DISK%"

# --- How you will use it later in your script ---
log_message "INFO" "Configuration file loaded successfully."

# ================= MILESTONE 2: MEMORY METRICS =================
# Our first target is monitoring Memory (RAM) Utilization. In a standard Linux environment, 
# you would just parse /proc/meminfo or run free -m. However, 
# Because Git Bash runs on Windows, the standard Linux utilities won't work out of the box, and we already know top is missing.
# Extract total and free memory using wmic and awk

TOTAL_MEM=$(wmic os get totalvisiblememorysize | awk 'NR==2 {print $1}')
FREE_MEM=$(wmic os get freephysicalmemory | awk 'NR==2 {print $1}')

# Clean up Windows carriage returns (\r) that can break Bash math
TOTAL_MEM=$(echo "$TOTAL_MEM" | tr -d '\r')
FREE_MEM=$(echo "$FREE_MEM" | tr -d '\r')

# echo "Total Memory Detected: $TOTAL_MEM KB"
# echo "Free Memory Detected: $FREE_MEM KB"

# Calculate used memory and percentage using integer math
USED_MEM=$((TOTAL_MEM - FREE_MEM))
MEM_PCT=$((USED_MEM * 100 / TOTAL_MEM))

# Output current status to the log
log_message "INFO" "Current Memory Utilization: ${MEM_PCT}% (Used: $((USED_MEM / 1024 / 1024))GB / Total: $((TOTAL_MEM / 1024 / 1024))GB)"

# Threshold check
if [ "$MEM_PCT" -ge "$ALERT_THRESHOLD_MEM" ]; then
    log_message "WARNING" "High Memory Usage Detected! Current: ${MEM_PCT}% (Threshold: ${ALERT_THRESHOLD_MEM}%)"
fi
# Extract disk usage percentage for the C drive
DISK_PCT=$(df -h /c | awk 'NR==2 {print $5}' | tr -d '%')

# Log current disk utilization status
log_message "INFO" "Current Disk Utilization on /c: ${DISK_PCT}%"

# Threshold check for disk space
if [ "$DISK_PCT" -ge "$ALERT_THRESHOLD_DISK" ]; then
    log_message "CRITICAL" "Low Disk Space Alert! Drive /c is at ${DISK_PCT}% capacity (Threshold: ${ALERT_THRESHOLD_DISK}%)"
fi

# --- Memory Threshold Check ---
if [ "$MEM_PCT" -ge "$ALERT_THRESHOLD_MEM" ]; then
    ALERT_MSG="High Memory Usage Detected! Current: ${MEM_PCT}% (Threshold: ${ALERT_THRESHOLD_MEM}%)"
    
    # 1. Log to main system history
    log_message "WARNING" "$ALERT_MSG"
    
    # 2. Route specifically to the high-priority alert log file
    echo "[$(date "+%Y-%m-%d %H:%M:%S")] [ALERT] $ALERT_MSG" >> "$ALERT_LOG"
fi

# --- Disk Threshold Check ---
if [ "$DISK_PCT" -ge "$ALERT_THRESHOLD_DISK" ]; then
    ALERT_MSG="Low Disk Space Alert! Drive /c is at ${DISK_PCT}% capacity (Threshold: ${ALERT_THRESHOLD_DISK}%)"
    
    # 1. Log to main system history
    log_message "CRITICAL" "$ALERT_MSG"
    
    # 2. Route specifically to the high-priority alert log file
    echo "[$(date "+%Y-%m-%d %H:%M:%S")] [ALERT] $ALERT_MSG" >> "$ALERT_LOG"
fi
# ====================================================================
# MILESTONE 3: ALERT ROUTING & DISPATCH MECHANISMS
# ====================================================================
send_email_alert() {
    # Guard Clause: Exit if there are no alerts to report
    if [ ! -s "$ALERT_LOG" ]; then
        return 0
    fi

    log_message "INFO" "Initiating live alert routing via Mailtrap Sandbox Relay..."

    # Connection credentials from image_b76175.png
    local SMTP_SERVER="smtp://sandbox.smtp.mailtrap.io:2525"
    local SMTP_USER="6c5adb3b177f37"
    local SMTP_PASS="Pass"  # <-- Paste your full uncovered password here
    
    local TO_EMAIL="eohoimiracle@gmail.com"
    local FROM_EMAIL="sysmon-agent@local.network"

    # Build the standard RFC 5322 email formatting envelope
    local TEMP_MAIL
    TEMP_MAIL=$(mktemp)

    echo "From: Security Agent <${FROM_EMAIL}>" > "$TEMP_MAIL"
    echo "To: Admin Team <${TO_EMAIL}>" >> "$TEMP_MAIL"
    echo "Subject: 🔴 CRITICAL SYSTEM BREACH DETECTED" >> "$TEMP_MAIL"
    echo "MIME-Version: 1.0" >> "$TEMP_MAIL"
    echo "Content-Type: text/plain; charset=UTF-8" >> "$TEMP_MAIL"
    echo "" >> "$TEMP_MAIL" # This empty line splits headers from the message body
    cat "$ALERT_LOG" >> "$TEMP_MAIL"

    # Send securely over the network via cURL
    if curl --ssl-reqd \
        --url "$SMTP_SERVER" \
        --user "${SMTP_USER}:${SMTP_PASS}" \
        --mail-from "$FROM_EMAIL" \
        --mail-rcpt "$TO_EMAIL" \
        --upload-file "$TEMP_MAIL" > /dev/null 2>&1; then
        
        log_message "INFO" "Alert notification email successfully delivered to Mailtrap sandbox."
    else
        log_message "WARNING" "Mail routing protocol failed. Check SMTP parameters."
    fi

    # Clean up the temporary mail envelope file safely
    rm -f "$TEMP_MAIL"
}
: '
send_email_alert() {
    # Guard Clause: If the alert log is empty, do nothing and exit the function cleanly
    if [ ! -s "$ALERT_LOG" ]; then
        return 0
    fi

    log_message "INFO" "Initiating automated alert routing protocol..."
    
    # Simulate an email envelope payload structure
    echo "----------------------------------------------------"
    echo "🔴 SENDING SYSTEM ALERT EMAIL..."
    echo "FROM: sysmon-agent@local.network"
    echo "TO: sysadmin-team@company.com"
    echo "SUBJECT: CRITICAL SYSTEM BREACH DETECTED"
    echo "BODY PUSHED:"
    cat "$ALERT_LOG"
    echo "----------------------------------------------------"

    # In a live cloud production environment, you would un-comment the line below:
    # cat "$ALERT_LOG" | mailx -s "CRITICAL SYSTEM BREACH DETECTED" sysadmin-team@company.com
    
    log_message "INFO" "Alert email successfully dispatched to administrative endpoints."
}
'
# ====================================================================
# EXECUTION LAYER
# ====================================================================
# Trigger the alert check at the end of the runtime sequence
send_email_alert
# ====================================================================
# MILESTONE 4: MAINTENANCE LAYER (LOG ROTATION)
# ====================================================================
rotate_logs() {
    # Guard Clause: If the main log file doesn't exist yet, skip rotation completely
    if [ ! -f "$LOG_FILE" ]; then
        return 0
    fi

    # Extract the current file size in bytes
    local FILE_SIZE
    FILE_SIZE=$(wc -c < "$LOG_FILE")

    # 100 KB max limit threshold (102400 Bytes)
    local MAX_SIZE=102400

    if [ "$FILE_SIZE" -gt "$MAX_SIZE" ]; then
        log_message "INFO" "Log maintenance threshold reached (${FILE_SIZE} bytes). Rotating system logs..."
        
        # Archive the old log file by renaming it with a timestamp suffix
        mv "$LOG_FILE" "${LOG_FILE}.old"
        
        # Spawn a brand new empty log file for subsequent loops
        touch "$LOG_FILE"
        
        log_message "INFO" "New log generation cycle initialized successfully."
    fi
}

# Run log maintenance right before concluding operations
rotate_logs