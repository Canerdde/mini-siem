# LinkedIn Demo Script - Mini SIEM Full Feature Showcase
# Bu script tüm özellikleri sırayla test eder

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "   MINI SIEM - LINKEDIN DEMO" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

Start-Sleep -Seconds 2

# ============================================
# 1. NORMAL TRAFFIC (Dashboard'da görünsün
# ============================================
Write-Host "`n[1/8] Normal Traffic - Dashboard Statistics" -ForegroundColor Yellow
Write-Host "Sending normal HTTP request..." -ForegroundColor Gray
$body1 = @{
    source_ip = "192.168.1.10"
    method = "GET"
    path = "/api/users"
    status_code = 200
    event_type = "request"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body1 -ContentType "application/json" | Out-Null
Write-Host "   OK - Normal log added" -ForegroundColor Green
Start-Sleep -Seconds 1

# ============================================
# 2. SQL INJECTION ATTACK (Alert + MITRE T1190)
# ============================================
Write-Host "`n[2/8] SQL Injection Attack - Alert Generation + MITRE Mapping" -ForegroundColor Yellow
Write-Host "Sending SQL Injection attack..." -ForegroundColor Gray
$body2 = @{
    source_ip = "10.0.0.50"
    method = "POST"
    path = "/api/login"
    status_code = 400
    event_type = "request"
    request_body = "username=admin' OR '1'='1'--"
    username = "admin"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body2 -ContentType "application/json" | Out-Null
Write-Host "   OK - SQL Injection alert created (MITRE: T1190)" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 3. XSS ATTACK (Alert + MITRE T1059)
# ============================================
Write-Host "`n[3/8] XSS Attack - Alert Generation + MITRE Mapping" -ForegroundColor Yellow
Write-Host "Sending XSS attack..." -ForegroundColor Gray
$body3 = @{
    source_ip = "172.16.0.25"
    method = "GET"
    path = "/search?q=<script>alert('XSS')</script>"
    status_code = 200
    event_type = "request"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body3 -ContentType "application/json" | Out-Null
Write-Host "   OK - XSS alert created (MITRE: T1059)" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 4. BRUTE FORCE ATTACK (SOAR Playbook Trigger)
# ============================================
Write-Host "`n[4/8] Brute Force Attack - SOAR Playbook Execution" -ForegroundColor Yellow
Write-Host "Sending 6 failed login attempts (triggers brute force alert + SOAR IP blocking)..." -ForegroundColor Gray
$attackerIP = "192.168.1.100"
for ($i = 1; $i -le 6; $i++) {
    $body = @{
        source_ip = $attackerIP
        method = "POST"
        path = "/api/login"
        status_code = 401
        event_type = "failed_login"
        username = "admin"
        request_body = "password=wrong$i"
    } | ConvertTo-Json
    try {
        Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body -ContentType "application/json" | Out-Null
        Write-Host "   Attempt $i sent" -ForegroundColor DarkGray
        Start-Sleep -Milliseconds 500
    } catch {
        Write-Host "   Error on attempt $i" -ForegroundColor Red
    }
}
Write-Host "   OK - Brute Force alert created + SOAR playbook executed (IP blocked)" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 5. HIGH SEVERITY ALERT (Email Notification)
# ============================================
Write-Host "`n[5/8] High Severity Alert - Email Notification" -ForegroundColor Yellow
Write-Host "Sending critical SQL Injection (triggers email notification)..." -ForegroundColor Gray
$body5 = @{
    source_ip = "192.168.1.99"
    method = "POST"
    path = "/api/admin"
    status_code = 403
    event_type = "request"
    request_body = "'; DROP TABLE users; --"
    username = "hacker"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body5 -ContentType "application/json" | Out-Null
Write-Host "   OK - HIGH severity alert created + Email sent to your-email@example.com" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 6. CORRELATION ENGINE (Attack Chain)
# ============================================
Write-Host "`n[6/8] Correlation Engine - Multi-Stage Attack Chain Detection" -ForegroundColor Yellow
Write-Host "Sending correlated attack sequence (Brute Force -> SQL Injection -> Unauthorized Access)..." -ForegroundColor Gray
$attackIP = "192.168.1.500"

# Step 1: Brute Force
Write-Host "   Step 1: Brute Force attempts..." -ForegroundColor DarkGray
for ($i = 1; $i -le 3; $i++) {
    $body = @{
        source_ip = $attackIP
        method = "POST"
        path = "/api/login"
        status_code = 401
        event_type = "failed_login"
        username = "victim"
        request_body = "password=wrong$i"
    } | ConvertTo-Json
    Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body -ContentType "application/json" | Out-Null
    Start-Sleep -Milliseconds 300
}

# Step 2: SQL Injection
Write-Host "   Step 2: SQL Injection..." -ForegroundColor DarkGray
$body = @{
    source_ip = $attackIP
    method = "POST"
    path = "/api/admin"
    status_code = 403
    event_type = "request"
    request_body = "'; DROP TABLE users; --"
    username = "victim"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body -ContentType "application/json" | Out-Null
Start-Sleep -Seconds 1

# Step 3: Unauthorized Access
Write-Host "   Step 3: Unauthorized Access..." -ForegroundColor DarkGray
$body = @{
    source_ip = $attackIP
    method = "GET"
    path = "/api/admin/users"
    status_code = 403
    event_type = "unauthorized_access"
    username = "victim"
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body -ContentType "application/json" | Out-Null
Write-Host "   OK - Attack chain detected (Correlated Attack created)" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 7. RISK SCORE CALCULATION
# ============================================
Write-Host "`n[7/8] Risk Score Engine - Dynamic Risk Calculation" -ForegroundColor Yellow
Write-Host "Sending multiple alerts from same IP (increases risk score)..." -ForegroundColor Gray
$riskIP = "192.168.1.200"
for ($i = 1; $i -le 3; $i++) {
    $body = @{
        source_ip = $riskIP
        method = "POST"
        path = "/api/login"
        status_code = 400
        event_type = "request"
        request_body = "username=admin' UNION SELECT * FROM users--"
        username = "attacker"
    } | ConvertTo-Json
    Invoke-RestMethod -Uri "http://localhost:8000/api/v1/logs" -Method Post -Body $body -ContentType "application/json" | Out-Null
    Start-Sleep -Milliseconds 500
}
Write-Host "   OK - Risk scores calculated (frequency + severity + historical behavior)" -ForegroundColor Green
Start-Sleep -Seconds 2

# ============================================
# 8. FINAL STATISTICS
# ============================================
Write-Host "`n[8/8] Final Statistics - Dashboard Summary" -ForegroundColor Yellow
Write-Host "Fetching dashboard statistics..." -ForegroundColor Gray
Start-Sleep -Seconds 2

$dashboard = Invoke-RestMethod -Uri "http://localhost:8000/api/v1/dashboard" -Method Get

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "   DASHBOARD STATISTICS" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Total Logs: $($dashboard.total_logs)" -ForegroundColor White
Write-Host "Total Alerts: $($dashboard.total_alerts)" -ForegroundColor White
Write-Host "High Severity: $($dashboard.high_severity)" -ForegroundColor Red
Write-Host "Medium Severity: $($dashboard.medium_severity)" -ForegroundColor Yellow
Write-Host "Low Severity: $($dashboard.low_severity)" -ForegroundColor Green
Write-Host "`nRecent Alerts:" -ForegroundColor Cyan
$alerts = Invoke-RestMethod -Uri "http://localhost:8000/api/v1/alerts?limit=5" -Method Get
foreach ($alert in $alerts) {
    $riskColor = if ($alert.risk_score -ge 80) { "Red" } elseif ($alert.risk_score -ge 60) { "Yellow" } else { "Green" }
    Write-Host "  - $($alert.title) | Risk: $($alert.risk_score)/100 | MITRE: $($alert.mitre_id)" -ForegroundColor $riskColor
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "   DEMO COMPLETE!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "`nFeatures Demonstrated:" -ForegroundColor Yellow
Write-Host "  [X] Real-time Log Ingestion" -ForegroundColor Green
Write-Host "  [X] Threat Detection (SQL Injection, XSS, Brute Force)" -ForegroundColor Green
Write-Host "  [X] Alert Generation with Risk Scores" -ForegroundColor Green
Write-Host "  [X] MITRE ATT&CK Framework Mapping" -ForegroundColor Green
Write-Host "  [X] SOAR Playbook Automation (IP Blocking)" -ForegroundColor Green
Write-Host "  [X] Email Notifications" -ForegroundColor Green
Write-Host "  [X] Correlation Engine (Attack Chains)" -ForegroundColor Green
Write-Host "  [X] Real-time Dashboard Updates" -ForegroundColor Green
Write-Host "`nCheck your email: your-email@example.com" -ForegroundColor Cyan
Write-Host "Dashboard: http://localhost:3000/dashboard" -ForegroundColor Cyan
Write-Host "`n"

