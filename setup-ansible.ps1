# =====================================================================
#  setup-ansible.ps1 - Chuan bi may phu cho Ansible (chay lai nhieu lan van an toan)
#  Cach chay: nhap dup CAI-DAT-MAY-PHU.bat (tu xin quyen Admin)
#
#   1. Dat IP tinh theo danh-sach-may.csv (tim may theo dia chi MAC)
#   2. Cai va bat OpenSSH Server
#   3. Dat PowerShell lam shell mac dinh cho SSH
#   4. Mo tuong lua cong 22 + ping (chi cho dai mang LAN)
#   5. Tao tai khoan labadmin (quyen Administrators)
#   6. Nap SSH key cua may chinh
#   7. Tat Fast Startup (de Wake-on-LAN hoat dong)
# =====================================================================

# ---------- CAU HINH ----------
$key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOfNYoUJXZwqwgOKHBizRJSGtIpeRkUxrGGk1XEgMEcB lab-admin"   # Dan NGUYEN dong tu: cat ~/.ssh/id_ed25519.pub
$password = ""                  # De trong "" -> tu tao mat khau ngau nhien (khong ai biet). Ansible dang nhap bang SSH key.
                                # KHONG ghi mat khau that vao day khi dua len GitHub.
$mainIP   = "192.168.1.0/24"    # Dai mang duoc phep SSH/ping vao may phu. "Any" = khong gioi han

# IP tinh
$gateway      = "192.168.1.1"
$dns          = @("210.245.1.253", "210.245.1.254")
$prefixLength = 24
# Neu khong co danh-sach-may.csv canh script (vd. tai rieng script tu GitHub) thi tai danh sach tu day:
$csvUrl   = "https://raw.githubusercontent.com/CerberusVN/lab/main/danh-sach-may.csv"
# ------------------------------

$ErrorActionPreference = "Stop"
$authFile = "C:\ProgramData\ssh\administrators_authorized_keys"
function NormMac($m) { ($m -replace '[:\.]', '-').Trim().ToUpper() }

try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw "Can chay bang quyen Administrator (nhap dup CAI-DAT-MAY-PHU.bat)." }
    if ($key -notmatch '^ssh-(ed25519|rsa) \S{20,}') {
        throw "Chua dan dung public key vao bien `$key (phai la nguyen dong ssh-ed25519 AAAA... rat dai)."
    }
    # Khong hoi mat khau: neu de trong thi tu tao mat khau ngau nhien 24 ky tu
    if (-not $password) {
        $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*-_=+'
        $bytes = New-Object byte[] 24
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
        $randomPw = $true
    } else { $randomPw = $false }

    # 1. Dat IP tinh theo danh sach
    Write-Host "1. Dat IP tinh..." -ForegroundColor Cyan
    $csvLines = $null
    $csvLocal = Join-Path $PSScriptRoot "danh-sach-may.csv"
    if (Test-Path $csvLocal) {
        $csvLines = Get-Content $csvLocal
    } elseif ($csvUrl) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $csvLines = (Invoke-WebRequest $csvUrl -UseBasicParsing).Content -split "`r?`n"
    }
    $pcName = $env:COMPUTERNAME
    $ifName = $null
    if (-not $csvLines) {
        Write-Host "   Khong co danh-sach-may.csv -> giu nguyen IP hien tai." -ForegroundColor Yellow
    } else {
        $rows = $csvLines | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') } | ConvertFrom-Csv
        $adapter = $null; $row = $null
        foreach ($a in (Get-NetAdapter -Physical | Sort-Object { $_.Status -ne 'Up' })) {
            $r = $rows | Where-Object { (NormMac $_.MAC) -eq (NormMac $a.MacAddress) } | Select-Object -First 1
            if ($r) { $adapter = $a; $row = $r; break }
        }
        if (-not $row) {
            Write-Host "   MAC cua may nay chua co trong danh-sach-may.csv -> giu nguyen IP hien tai." -ForegroundColor Yellow
            Get-NetAdapter -Physical | Format-Table Name, MacAddress, Status -AutoSize | Out-Host
        } elseif ($adapter.Status -ne 'Up') {
            throw "Card '$($adapter.Name)' cua $($row.Ten) chua cam day mang."
        } else {
            $pcName = $row.Ten.Trim(); $ifName = $adapter.Name; $ip = $row.IP.Trim()
            $ipIf   = Get-NetIPInterface -InterfaceAlias $ifName -AddressFamily IPv4
            $curIps = @(Get-NetIPAddress -InterfaceAlias $ifName -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
            if ($ipIf.Dhcp -eq 'Disabled' -and $curIps -contains $ip) {
                Write-Host "   $pcName da co IP tinh $ip." -ForegroundColor Green
            } else {
                # IP co bi may khac chiem khong?
                $null = Test-Connection $ip -Count 1 -Quiet -ErrorAction SilentlyContinue
                $nb = Get-NetNeighbor -IPAddress $ip -ErrorAction SilentlyContinue | Where-Object {
                    $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and
                    (NormMac $_.LinkLayerAddress) -ne (NormMac $adapter.MacAddress) }
                if ($nb) { throw "IP $ip dang bi may khac dung (MAC $($nb[0].LinkLayerAddress)). Doi IP trong danh-sach-may.csv." }

                # Moi loi trong khoi nay -> tra ve DHCP de may khong bi mat mang
                $okNet = $false
                try {
                    Set-NetIPInterface -InterfaceAlias $ifName -AddressFamily IPv4 -Dhcp Disabled
                    Get-NetIPAddress -InterfaceAlias $ifName -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
                    Get-NetRoute -InterfaceAlias $ifName -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
                    New-NetIPAddress -InterfaceAlias $ifName -IPAddress $ip -PrefixLength $prefixLength -DefaultGateway $gateway | Out-Null
                    Set-DnsClientServerAddress -InterfaceAlias $ifName -ServerAddresses $dns
                    # Windows can vai giay kiem tra trung IP -> thu toi da ~30 giay
                    for ($i = 0; $i -lt 10 -and -not $okNet; $i++) {
                        Start-Sleep -Seconds 3
                        $okNet = Test-Connection $gateway -Count 1 -Quiet
                    }
                    if (-not $okNet) { throw "Khong ping duoc gateway $gateway sau 30 giay." }
                } catch {
                    Write-Host "   Loi khi dat IP tinh: $($_.Exception.Message) -> tra ve DHCP..." -ForegroundColor Yellow
                    Get-NetIPAddress -InterfaceAlias $ifName -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
                    Get-NetRoute -InterfaceAlias $ifName -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
                    Set-NetIPInterface -InterfaceAlias $ifName -AddressFamily IPv4 -Dhcp Enabled
                    Set-DnsClientServerAddress -InterfaceAlias $ifName -ResetServerAddresses
                    throw "Dat IP tinh $ip that bai, may da tro lai DHCP. Kiem tra gateway/IP trong cau hinh."
                }
                Write-Host "   $pcName -> IP tinh $ip (card '$ifName')." -ForegroundColor Green
            }
        }
    }

    # 2. Cai va bat OpenSSH Server
    Write-Host "2. Cai OpenSSH Server (1-3 phut)..." -ForegroundColor Cyan
    # Cach 1: cai qua Windows Update (Optional Features)
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
        try {
            $cap = Get-WindowsCapability -Online -Name "OpenSSH.Server*" | Select-Object -First 1
            if ($cap -and $cap.State -ne "Installed") { Add-WindowsCapability -Online -Name $cap.Name | Out-Null }
        } catch {
            Write-Host "   Cai qua Windows Update that bai: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    # Cach 2 (du phong, khong can Internet): file OpenSSH-Win64-*.msi dat canh script
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
        $msi = Get-ChildItem -Path $PSScriptRoot -Filter "OpenSSH-*.msi" | Select-Object -First 1
        if ($msi) {
            Write-Host "   Cai tu file $($msi.Name)..." -ForegroundColor Yellow
            Start-Process msiexec.exe -ArgumentList "/i `"$($msi.FullName)`" /qn" -Wait
        }
    }
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
        $st = (Get-WindowsCapability -Online -Name "OpenSSH.Server*" -ErrorAction SilentlyContinue | Select-Object -First 1).State
        if ($st -eq "InstallPending") { throw "OpenSSH dang cho khoi dong lai. Hay restart may roi chay lai .bat." }
        throw "Khong cai duoc OpenSSH Server. Tai file OpenSSH-Win64-v*.msi tu github.com/PowerShell/Win32-OpenSSH/releases, dat canh script roi chay lai."
    }
    Set-Service -Name sshd -StartupType Automatic
    Start-Service sshd

    # 3. Dat PowerShell lam shell mac dinh cho SSH
    Write-Host "3. Dat PowerShell lam shell mac dinh..." -ForegroundColor Cyan
    New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
    New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
      -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null

    # 4. Tuong lua: mo cong 22 + ping cho may chinh, ap dung cho MOI loai mang (Public/Private)
    Write-Host "4. Mo tuong lua cong 22 va ping..." -ForegroundColor Cyan
    $sshRule = Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP","sshd" -ErrorAction SilentlyContinue
    if ($sshRule) {
        $sshRule | Set-NetFirewallRule -Enabled True -Profile Any -RemoteAddress $mainIP
    } else {
        New-NetFirewallRule -Name sshd -DisplayName "OpenSSH Server" -Enabled True -Profile Any `
          -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -RemoteAddress $mainIP | Out-Null
    }
    $pingRule = Get-NetFirewallRule -Name "lab-ping-in" -ErrorAction SilentlyContinue
    if ($pingRule) {
        $pingRule | Set-NetFirewallRule -Enabled True -Profile Any -RemoteAddress $mainIP
    } else {
        New-NetFirewallRule -Name "lab-ping-in" -DisplayName "Lab - Allow Ping" -Enabled True -Profile Any `
          -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow -RemoteAddress $mainIP | Out-Null
    }

    # 5. Tao tai khoan quan tri dung chung
    Write-Host "5. Tao tai khoan labadmin..." -ForegroundColor Cyan
    $secPw = ConvertTo-SecureString $password -AsPlainText -Force
    $password = $null
    if (Get-LocalUser -Name "labadmin" -ErrorAction SilentlyContinue) {
        # Da co: giu nguyen mat khau cu neu dang dung mat khau ngau nhien
        if ($randomPw) { Set-LocalUser -Name "labadmin" -PasswordNeverExpires $true }
        else           { Set-LocalUser -Name "labadmin" -Password $secPw -PasswordNeverExpires $true }
        Write-Host "   labadmin da co -> $(if ($randomPw) {'giu nguyen mat khau'} else {'dat lai mat khau'})."
    } else {
        New-LocalUser -Name "labadmin" -Password $secPw -PasswordNeverExpires | Out-Null
        Write-Host "   Da tao labadmin (mat khau $(if ($randomPw) {'ngau nhien, khong ai biet'} else {'theo cau hinh'}))."
    }
    # Tim nhom Administrators theo SID -> chay dung ca tren Windows tieng Viet/ngon ngu khac
    $admins = (Get-LocalGroup -SID "S-1-5-32-544").Name
    if (-not (Get-LocalGroupMember -Group $admins | Where-Object { $_.Name -like "*\labadmin" })) {
        Add-LocalGroupMember -Group $admins -Member "labadmin"
    }

    # 6. Nap SSH key cua may chinh
    Write-Host "6. Nap SSH key..." -ForegroundColor Cyan
    Set-Content -Path $authFile -Value $key -Encoding Ascii
    icacls.exe $authFile /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null

    # Chi cho dang nhap SSH bang key (tat dang nhap bang mat khau).
    # Dat o DAU file: sshd lay gia tri dau tien, va tranh roi vao khoi "Match" o cuoi file.
    $cfgFile = "C:\ProgramData\ssh\sshd_config"
    if (Test-Path $cfgFile) {
        $lines = Get-Content $cfgFile
        if ($lines.Count -eq 0 -or $lines[0] -ne 'PasswordAuthentication no') {
            Set-Content -Path $cfgFile -Encoding Ascii -Value (@('PasswordAuthentication no') + $lines)
        }
        Write-Host "   SSH: chi dang nhap bang key."
    }
    Restart-Service sshd

    # 7. Tat Fast Startup de Wake-on-LAN hoat dong (WOL trong BIOS van phai bat tay)
    Write-Host "7. Tat Fast Startup..." -ForegroundColor Cyan
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" `
      -Name HiberbootEnabled -Value 0 -Type DWord

    # Tong ket
    if ($ifName) { $cfg = Get-NetIPConfiguration -InterfaceAlias $ifName }
    else { $cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1 }
    $curIp = ($cfg.IPv4Address | Select-Object -First 1).IPAddress
    $mac   = $cfg.NetAdapter.MacAddress
    $port  = (Test-NetConnection -ComputerName localhost -Port 22 -WarningAction SilentlyContinue).TcpTestSucceeded
    Write-Host "`n================ HOAN TAT ================" -ForegroundColor Green
    Write-Host "  May      : $pcName"
    Write-Host "  IP       : $curIp  $(if ($ifName) {'(tinh)'} else {'(DHCP - chua co trong danh sach!)'})"
    Write-Host "  sshd     : $((Get-Service sshd).Status), cong 22: $(if ($port) {'MO'} else {'DONG'})"
    Write-Host "  Card mang: $($cfg.InterfaceAlias)  (nen cam day, WOL khong chay qua Wi-Fi)"
    if (-not $ifName) {
        Write-Host "  Them dong nay vao danh-sach-may.csv roi chay lai:" -ForegroundColor Yellow
        Write-Host "    $pcName,$mac,192.168.1.???" -ForegroundColor White
    }
    Write-Host "==========================================" -ForegroundColor Green
}
catch {
    Write-Host "`n[LOI] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
