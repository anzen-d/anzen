# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# windows/tests/anzen.Tests.ps1 — Pester 5 tests for the platform-independent
# parts of anzen.ps1 (IDs, accept file, scores, JSON layout). Windows-only checks
# need a real Windows host; these run anywhere pwsh runs, including Linux CI.

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'anzen.ps1')
    function Reset-Findings { $script:Findings.Clear(); $script:Accepted = @{}; $script:Section = 'General' }
    $Quiet = $true
}

Describe 'Get-FindingId' {
    It 'matches the Linux edition for the same section and message' {
        # Expected values computed by lib/output.sh _finding_id
        Get-FindingId 'System Information' 'Disk C: 93% used' | Should -Be 'system-information-abe54821'
        Get-FindingId 'Local Accounts' '3 users found (x)' | Should -Be 'local-accounts-c2175ccc'
        Get-FindingId 'Container Security' '[docker] portainer mounts sensitive path: /var/run/docker.sock  [CIS 5.5]' |
            Should -Be 'container-security-9bdb5279'
    }
    It 'ignores volatile numbers' {
        Get-FindingId 'Windows Update' 'Last update installed 12 days ago (KB1)' |
            Should -Be (Get-FindingId 'Windows Update' 'Last update installed 40 days ago (KB1)')
    }
}

Describe 'Accepted risks' {
    BeforeEach { Reset-Findings }
    It 'turns an accepted FAIL into INFO until the expiry date' {
        $script:Section = 'SMB'
        $id = Get-FindingId 'SMB' 'SMBv1 server enabled'
        $f = New-TemporaryFile
        Set-Content $f "$id 2999-01-01 legacy scanner"
        Import-AcceptFile $f
        Fail 'SMBv1 server enabled' 'x' 6>$null
        $script:Findings[0].level | Should -Be 'INFO'
        $script:Findings[0].message | Should -Match 'accepted until 2999-01-01: legacy scanner'
    }
    It 'keeps FAIL after the expiry date' {
        $script:Section = 'SMB'
        $f = New-TemporaryFile
        Set-Content $f "$(Get-FindingId 'SMB' 'SMBv1 server enabled') 2000-01-01 old"
        Import-AcceptFile $f
        Fail 'SMBv1 server enabled' 'x' 6>$null
        $script:Findings[0].level | Should -Be 'FAIL'
        $script:Findings[0].message | Should -Match 'acceptance expired'
    }
}

Describe 'Scores and JSON report' {
    BeforeEach { Reset-Findings }
    It 'scores sections like the Linux edition' {
        $script:Section = 'A'; Fail 'one' 6>$null; Warn 'two' 6>$null
        $script:Section = 'B'; Ok 'fine' 6>$null
        $s = @(Get-SectionScores)
        ($s | Where-Object name -eq 'A').score | Should -Be 87
        ($s | Where-Object name -eq 'B').score | Should -Be 100
    }
    It 'writes valid JSON in the line layout the history parser expects' {
        $script:Section = 'SMB'; Fail 'quote " and back\slash' 'cmd "x"' 6>$null
        $out = Join-Path ([IO.Path]::GetTempPath()) 'anzen-test.json'
        Write-JsonReport $out @(Get-SectionScores) 90
        $j = Get-Content $out -Raw | ConvertFrom-Json
        $j.findings[0].message | Should -Be 'quote " and back\slash'
        $j.summary.score | Should -Be 90
        (Get-Content $out) -match '^    \{"id": "smb-[0-9a-f]{8}", "level": "FAIL", "section": "SMB", "message": ' | Should -Not -BeNullOrEmpty
    }
}

Describe 'Trust store check helpers' {
    It 'computes the same SHA-256 fingerprint as the Linux edition' {
        $pem = Get-Content (Join-Path $PSScriptRoot '..' '..' 'tests' 'fixtures' 'emudhra-dv-g3b.pem') -Raw
        $b64 = ($pem -replace '-----[^-]+-----', '') -replace '\s', ''
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($b64))
        Get-CertSha256 $cert | Should -Be '42C4ACCD12C4F59597925E1A08A7A90102608543809308D50EC427E118BA1493'
    }
    It 'reads the shared distrusted list' {
        $list = @(Get-DistrustedList (Join-Path $PSScriptRoot '..' '..' 'lib' 'data' 'distrusted-certs.tsv'))
        $list.Count | Should -BeGreaterThan 15
        ($list | Where-Object Sha256 -eq '42C4ACCD12C4F59597925E1A08A7A90102608543809308D50EC427E118BA1493').Severity | Should -Be 'FAIL'
    }
}

Describe 'Remedy and path helpers' {
    It 'quotes values as PowerShell literals, curly quotes included' {
        ConvertTo-PsLiteral "it's" | Should -Be "'it''s'"
        ConvertTo-PsLiteral "a$([char]0x2019)b" | Should -Be "'a$([char]0x2019)$([char]0x2019)b'"
    }
    It 'finds the executable in service command lines' {
        Get-ExePath '"C:\Program Files\App\svc.exe" -k x' | Should -Be 'C:\Program Files\App\svc.exe'
        Get-ExePath 'C:\Program Files\App\svc.exe -k x'   | Should -Be 'C:\Program Files\App\svc.exe'
        Get-ExePath 'C:\Windows\system32\svchost.exe -k netsvcs' | Should -Be 'C:\Windows\system32\svchost.exe'
    }
    It 'reads the audit policy backup CSV by GUID' {
        $csv = Join-Path ([IO.Path]::GetTempPath()) 'anzen-auditpol-test.csv'
        Set-Content $csv @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
            'PC,System,Anmeldung,{0cce9215-69ae-11d9-bed3-505054503030},Erfolg und Fehler,,3',
            'PC,System,Prozesserstellung,{0CCE922B-69AE-11D9-BED3-505054503030},Keine Überwachung,,0',
            ',,Option:CrashOnAuditFail,,Disabled,,0')
        $m = Read-AuditPolicy $csv
        $m['{0CCE9215-69AE-11D9-BED3-505054503030}'] | Should -Be 3
        $m['{0CCE922B-69AE-11D9-BED3-505054503030}'] | Should -Be 0
        $m.Count | Should -Be 2
    }
}

Describe 'New Windows checks' {
    BeforeAll {
        # Windows-only cmdlets: stand-ins so Pester can mock them on any platform
        foreach ($c in 'Get-CimInstance', 'Get-ScheduledTask', 'Get-MpPreference', 'Get-MpComputerStatus', 'Get-Service',
                       'Get-NetFirewallProfile', 'Get-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter') {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { New-Item -Path "function:global:$c" -Value { } | Out-Null }
        }
    }
    BeforeEach { Reset-Findings }

    It 'flags writable service binaries and unquoted paths' {
        Mock Get-CimInstance { @(
            [pscustomobject]@{ Name = 'Good'; PathName = 'C:\Windows\system32\svchost.exe -k x'; StartName = 'LocalSystem' },
            [pscustomobject]@{ Name = 'BadBin'; PathName = '"C:\Apps\bad.exe"'; StartName = 'LocalSystem' },
            [pscustomobject]@{ Name = 'VendorSvc'; PathName = 'C:\Program Files\Vendor App\svc.exe -run'; StartName = 'LocalSystem' }) }
        Mock Get-ScheduledTask { @() }
        Mock Test-Path { $true }
        Mock Test-UserWritable { $Path -eq 'C:\Apps\bad.exe' }
        Mock Get-RegValue { $null }
        Invoke-PrivEscCheck 6>$null
        $f = $script:Findings
        ($f | Where-Object { $_.level -eq 'FAIL' -and $_.message -eq 'Service BadBin runs as LocalSystem from a user-writable file: C:\Apps\bad.exe' }) | Should -Not -BeNullOrEmpty
        $u = $f | Where-Object { $_.message -like 'Service VendorSvc has an unquoted path*' }
        $u.level | Should -Be 'WARN'
        $u.remedy | Should -Be "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\VendorSvc' ImagePath '`"C:\Program Files\Vendor App\svc.exe`" -run'"
        @($f | Where-Object message -like 'Service Good*').Count | Should -Be 0
        ($f | Where-Object message -eq 'AlwaysInstallElevated off').level | Should -Be 'OK'
    }
    It 'flags the Print Spooler on a domain controller and unsafe Point and Print' {
        Mock Get-CimInstance { if ("$args $(Get-Variable ClassName -ValueOnly -ErrorAction SilentlyContinue)" -match 'ComputerSystem') { [pscustomobject]@{ DomainRole = 5 } } }
        Mock Get-ScheduledTask { @() }
        Mock Get-Service { [pscustomobject]@{ Name = 'Spooler'; Status = 'Running' } }
        Mock Get-RegValue { if ($Name -eq 'RestrictDriverInstallationToAdministrators') { 0 } }
        Invoke-PrivEscCheck 6>$null
        $f = $script:Findings
        ($f | Where-Object message -eq 'Print Spooler running on a domain controller').level | Should -Be 'FAIL'
        ($f | Where-Object message -eq 'Point and Print lets non-admins install printer drivers (PrintNightmare)').level | Should -Be 'FAIL'
    }
    It 'leaves the Print Spooler alone on workstations' {
        Mock Get-CimInstance { if ("$args $(Get-Variable ClassName -ValueOnly -ErrorAction SilentlyContinue)" -match 'ComputerSystem') { [pscustomobject]@{ DomainRole = 1 } } }
        Mock Get-ScheduledTask { @() }
        Mock Get-Service { [pscustomobject]@{ Name = 'Spooler'; Status = 'Running' } }
        Mock Get-RegValue { $null }
        Invoke-PrivEscCheck 6>$null
        @($script:Findings | Where-Object message -like '*Spooler*').Count | Should -Be 0
    }
    It 'reports application control state' {
        if (-not (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-AppLockerPolicy -Value { } | Out-Null }
        Mock Get-CimInstance { [pscustomobject]@{ UsermodeCodeIntegrityPolicyEnforcementStatus = 0 } }
        Mock Get-AppLockerPolicy { [pscustomobject]@{ RuleCollections = @(
            [pscustomobject]@{ RuleCollectionType = 'Exe'; EnforcementMode = 'Enabled' },
            [pscustomobject]@{ RuleCollectionType = 'Script'; EnforcementMode = 'AuditOnly' }) } }
        Mock Get-Service { [pscustomobject]@{ Name = 'AppIDSvc'; Status = 'Stopped' } }
        Invoke-AppControlCheck 6>$null
        ($script:Findings | Where-Object message -eq 'AppLocker rules are enforced but the Application Identity service is not running').level | Should -Be 'WARN'
        Reset-Findings
        Mock Get-Service { [pscustomobject]@{ Name = 'AppIDSvc'; Status = 'Running' } }
        Invoke-AppControlCheck 6>$null
        ($script:Findings | Where-Object message -eq 'AppLocker enforced for: Exe').level | Should -Be 'OK'
        Reset-Findings
        Mock Get-AppLockerPolicy { }
        Mock Get-CimInstance { [pscustomobject]@{ UsermodeCodeIntegrityPolicyEnforcementStatus = 1 } }
        Invoke-AppControlCheck 6>$null
        ($script:Findings | Where-Object message -like '*audit mode only').level | Should -Be 'INFO'
        Reset-Findings
        Mock Get-CimInstance { [pscustomobject]@{ UsermodeCodeIntegrityPolicyEnforcementStatus = 2 } }
        Invoke-AppControlCheck 6>$null
        ($script:Findings | Where-Object message -like 'App Control for Business*').level | Should -Be 'OK'
        $script:Findings.Count | Should -Be 1
    }
    It 'flags inbound rules that allow any traffic' {
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block' } }
        Mock Get-NetFirewallRule { if ("$args $(Get-Variable PolicyStore -ValueOnly -ErrorAction SilentlyContinue)" -notmatch 'RSOP') { @(
            [pscustomobject]@{ Name = 'open-all'; DisplayName = "Bob's test" },
            [pscustomobject]@{ Name = 'rdp'; DisplayName = 'Remote Desktop' }) } }
        Mock Get-NetFirewallPortFilter { @(
            [pscustomobject]@{ InstanceID = 'open-all'; Protocol = 'Any' },
            [pscustomobject]@{ InstanceID = 'rdp'; Protocol = 'TCP' }) }
        Mock Get-NetFirewallAddressFilter { @(
            [pscustomobject]@{ InstanceID = 'open-all'; RemoteAddress = 'Any' },
            [pscustomobject]@{ InstanceID = 'rdp'; RemoteAddress = 'Any' }) }
        Mock Get-NetFirewallApplicationFilter { @(
            [pscustomobject]@{ InstanceID = 'open-all'; Program = 'Any' },
            [pscustomobject]@{ InstanceID = 'rdp'; Program = 'Any' }) }
        Invoke-FirewallCheck 6>$null
        $w = @($script:Findings | Where-Object message -like 'Firewall rule *')
        $w.Count | Should -Be 1
        $w[0].message | Should -Be "Firewall rule 'Bob's test' allows any inbound traffic"
        $w[0].remedy | Should -Be "Disable-NetFirewallRule -Name 'open-all'"
    }

    It 'lists recommended ASR rules that are not in block mode' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        Mock Get-MpPreference { [pscustomobject]@{
            AttackSurfaceReductionRules_Ids = @('9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2', '56a863a9-875e-4185-98a7-b882c64b5ce5')
            AttackSurfaceReductionRules_Actions = @(1, 2) } }
        Invoke-AsrCheck 6>$null
        $w = $script:Findings | Where-Object level -eq 'WARN'
        $w.message | Should -Be 'Recommended Attack Surface Reduction rules not in block mode (6 rules)'
        $w.remedy | Should -Match '^Add-MpPreference -AttackSurfaceReductionRules_Ids 56a863a9-875e-4185-98a7-b882c64b5ce5,'
        $w.remedy | Should -Not -Match '9e6c4e1f'
        ($script:Findings | Where-Object message -like 'ASR rule audit:*').Count | Should -Be 1
    }

    It 'checks Defender cloud protection and PUA blocking' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1 } }
        Mock Get-MpPreference { [pscustomobject]@{ MAPSReporting = 0; PUAProtection = 0 } }
        Invoke-DefenderCheck 6>$null
        ($script:Findings | Where-Object message -eq 'Cloud-delivered protection off (MAPS reporting disabled)').level | Should -Be 'WARN'
        ($script:Findings | Where-Object message -eq 'Potentially unwanted app blocking off').remedy | Should -Be 'Set-MpPreference -PUAProtection Enabled'
        Reset-Findings
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Passive Mode'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1 } }
        Invoke-DefenderCheck 6>$null
        @($script:Findings | Where-Object message -like '*unwanted*').Count | Should -Be 0
    }
    It 'checks the Windows Hello PIN policy and convenience PIN' {
        if (-not (Get-Command net -ErrorAction SilentlyContinue)) { New-Item -Path function:global:net -Value { } | Out-Null }
        Mock Get-RegValue { switch ($Name) { 'MinimumPINLength' { 4 } 'AllowDomainPINLogon' { 1 } default { $null } } }
        Invoke-PasswordPolicyCheck 6>$null
        ($script:Findings | Where-Object message -eq 'Windows Hello PIN minimum length (4) below 6').level | Should -Be 'WARN'
        ($script:Findings | Where-Object message -like 'Convenience PIN sign-in on*').level | Should -Be 'WARN'
    }
    It 'skips ASR when Defender is passive' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Passive Mode' } }
        Mock Get-MpPreference { throw 'not called' }
        Invoke-AsrCheck 6>$null
        $script:Findings[0].level | Should -Be 'INFO'
    }
}

Describe 'HTML, TXT and SARIF reports' {
    BeforeEach {
        Reset-Findings
        $script:Section = 'Credential Protection'
        Fail 'evil <script>alert(1)</script>' 'fix "now"' 6>$null
        $script:Section = 'SMB'; Ok 'SMBv1 server disabled' 6>$null
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('anzen-rep-' + [guid]::NewGuid().ToString('N'))
    }
    It 'escapes findings in HTML' {
        Write-HtmlReport (Join-Path $dir 'r.html') @(Get-SectionScores) 90
        $h = Get-Content (Join-Path $dir 'r.html') -Raw
        $h | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $h | Should -Not -Match '<script>alert'
        $h | Should -Match 'fix &quot;now&quot;'
    }
    It 'writes the text report with IDs and fixes' {
        Write-TxtReport (Join-Path $dir 'r.txt') @(Get-SectionScores) 90
        $t = Get-Content (Join-Path $dir 'r.txt') -Raw
        $t | Should -Match '--- Credential Protection ---'
        $t | Should -Match 'Fix: fix "now"'
        $t | Should -Match 'ID:  credential-protection-[0-9a-f]{8}'
    }
    It 'writes SARIF with the Linux rule IDs and fingerprints' {
        Write-SarifReport (Join-Path $dir 'r.sarif.json')
        $j = Get-Content (Join-Path $dir 'r.sarif.json') -Raw | ConvertFrom-Json
        $j.version | Should -Be '2.1.0'
        @($j.runs[0].results).Count | Should -Be 1
        $j.runs[0].results[0].ruleId | Should -Be 'credential-protection'
        $j.runs[0].results[0].level | Should -Be 'error'
        $j.runs[0].results[0].partialFingerprints.'anzenFindingId/v1' | Should -Be $script:Findings[0].id
    }
    It 'swaps the -Output extension per format like anzen.sh' {
        $Output = 'C:\r\out.json'
        Get-ReportPath 'html' 3 's' | Should -Be 'C:\r\out.html'
        Get-ReportPath 'sarif.json' 3 's' | Should -Be 'C:\r\out.sarif.json'
        Get-ReportPath 'json' 1 's' | Should -Be 'C:\r\out.json'
        $Output = 'C:\r\out.sarif.json'
        Get-ReportPath 'txt' 2 's' | Should -Be 'C:\r\out.txt'
        Get-ReportPath 'v2.json' 2 's' | Should -Be 'C:\r\out.v2.json'
        $Output = ''
        Split-Path -Leaf (Get-ReportPath 'v2.json' 2 's') | Should -Be 'anzen-v2_s.json'
    }
}

Describe 'Regressions and notifications' {
    BeforeEach { Reset-Findings }
    It 'reports only FAILs missing from the previous run' {
        $script:Section = 'SMB'; Fail 'old one' 6>$null; Fail 'new one' 6>$null
        $prev = Join-Path ([IO.Path]::GetTempPath()) 'anzen-prev.json'
        Set-Content $prev ('{"findings": [{"id": "' + (Get-FindingId 'SMB' 'old one') + '", "level": "FAIL"}]}')
        Get-NewFails $prev $script:Findings | Should -Be @('new one')
        Get-NewFails '' $script:Findings | Should -HaveCount 2
    }
    It 'applies -NotifyOn and sends the token from the environment only' {
        $NtfyUrl = 'https://ntfy.example.com/topic'; $Offline = $false
        $env:NOTIFY_NTFY_TOKEN = 'tk_test'
        Mock Invoke-RestMethod { }
        $NotifyOn = 'regression'
        Send-Notification 2 70 @() 'pc1'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        Send-Notification 2 70 @('a new fail') 'pc1'
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Headers.Title -eq 'Anzen: 1 new FAIL(s) on pc1' -and $Headers.Priority -eq 'high' -and
            $Headers.Authorization -eq 'Bearer tk_test' -and $Uri -eq 'https://ntfy.example.com/topic' }
        $NotifyOn = 'always'; $Offline = $true
        Send-Notification 0 100 @() 'pc1'
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        Remove-Item Env:NOTIFY_NTFY_TOKEN
    }
}

Describe 'Fleet (-Remote)' {
    It 'keeps unsafe reported host names out of history paths' {
        Get-SafeHostName 'PC1.corp.example' 'pc1' | Should -Be 'pc1.corp.example'
        Get-SafeHostName '..\..\evil' 'pc1' | Should -Be 'pc1'
        Get-SafeHostName 'a..b' 'pc1' | Should -Be 'pc1'
    }
    It 'stores remote reports in history and returns the remote exit code' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('anzen-fleet-' + [guid]::NewGuid().ToString('N'))
        $History = Join-Path $tmp 'history'; $Output = Join-Path $tmp 'out.json'; $NtfyUrl = ''
        $json = '{"hostname": "pc1", "summary": {"fail": 1, "warn": 0, "ok": 2, "info": 0, "score": 90}, "findings": [{"id": "smb-00000000", "level": "FAIL", "message": "x"}]}'
        Mock Invoke-Command { @{ rc = 1; json = $json; html = '<html></html>' } }
        $rc = Invoke-Fleet @('pc1') @('json', 'html') @() 6>$null
        $rc | Should -Be 1
        @(Get-ChildItem (Join-Path $History 'pc1') -Filter *.json).Count | Should -Be 1
        Get-Content (Join-Path $tmp 'out.html') -Raw | Should -Be '<html></html>'
        Invoke-Fleet @('bad host') @('json') @() 2>$null 6>$null | Should -Be 255
    }
}

Describe 'Controls and CSV' {
    BeforeEach { Reset-Findings }
    It 'maps findings with the shared controls.tsv' {
        Get-Controls 'SSH Configuration' 'PermitRootLogin yes' | Should -Be 'NIST AC-6(2), IA-2; CIS 5.4'
        Get-Controls 'BitLocker' 'System drive C: not protected by BitLocker' | Should -Be 'NIST SC-28; CIS 3.11'
        Get-Controls 'Made Up' 'x' | Should -Be ''
    }
    It 'writes CSV with quoting and formula defusing' {
        $script:Section = 'SMB'; Fail 'say "hi", go' '=cmd' 6>$null
        $out = Join-Path ([IO.Path]::GetTempPath()) 'anzen-test.csv'
        Write-CsvReport $out
        $rows = @(Import-Csv $out)
        $rows[0].message | Should -Be 'say "hi", go'
        $rows[0].remedy | Should -Be "'=cmd"
        $rows[0].controls | Should -Be 'NIST CM-7, SC-7; CIS 4.8'
    }
}

Describe 'Null sessions, WSUS and task scripts' {
    BeforeEach { Reset-Findings }
    It 'finds the script a task script host runs' {
        Get-TaskScriptPath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile -File "C:\Ops\My Scripts\backup.ps1" -x' |
            Should -Be 'C:\Ops\My Scripts\backup.ps1'
        Get-TaskScriptPath 'C:\Windows\System32\cmd.exe' '/c C:\Ops\run.bat' | Should -Be 'C:\Ops\run.bat'
        Get-TaskScriptPath 'C:\Apps\tool.exe' '-f C:\Ops\x.ps1' | Should -BeNullOrEmpty
    }
    It 'flags null-session settings' {
        if (-not (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-SmbServerConfiguration -Value { } | Out-Null }
        if (-not (Get-Command Get-SmbClientConfiguration -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-SmbClientConfiguration -Value { } | Out-Null }
        Mock Get-SmbClientConfiguration { [pscustomobject]@{ RequireSecuritySignature = $true } }
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true } }
        Mock Get-RegValue { switch ($Name) { 'RestrictNullSessAccess' { 0 } 'RestrictAnonymousSAM' { 1 } 'EveryoneIncludesAnonymous' { 0 } 'RestrictAnonymous' { 0 } 'NullSessionShares' { @('PUBLIC') } default { $null } } }
        Invoke-SmbCheck 6>$null
        $f = $script:Findings
        ($f | Where-Object message -eq 'SMB server allows null-session access to shares and named pipes').level | Should -Be 'FAIL'
        ($f | Where-Object message -eq 'Anonymous users can enumerate shares (RestrictAnonymous=0)').level | Should -Be 'WARN'
        ($f | Where-Object message -eq 'Shares open to null sessions: PUBLIC').level | Should -Be 'WARN'
        @($f | Where-Object message -like '*RestrictAnonymousSAM*').Count | Should -Be 0
    }
    It 'flags shares that give Everyone write access' {
        foreach ($c in 'Get-SmbServerConfiguration', 'Get-SmbClientConfiguration', 'Get-SmbShare', 'Get-SmbShareAccess') {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { New-Item -Path "function:global:$c" -Value { } | Out-Null }
        }
        Mock Get-SmbClientConfiguration { [pscustomobject]@{ RequireSecuritySignature = $true } }
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true } }
        Mock Get-RegValue { switch ($Name) { 'RestrictAnonymous' { 1 } default { $null } } }
        Mock Get-SmbShare { @([pscustomobject]@{ Name = 'Team' }, [pscustomobject]@{ Name = 'Docs' }) }
        Mock Get-SmbShareAccess {
            $n = "$args $(Get-Variable Name -ValueOnly -ErrorAction SilentlyContinue)"
            if ($n -match 'Team') { @(
                [pscustomobject]@{ AccountName = 'Everyone'; AccessRight = 'Change'; AccessControlType = 'Allow' },
                [pscustomobject]@{ AccountName = 'BUILTIN\Administrators'; AccessRight = 'Full'; AccessControlType = 'Allow' }) }
            else { @([pscustomobject]@{ AccountName = 'Everyone'; AccessRight = 'Read'; AccessControlType = 'Allow' }) }
        }
        Invoke-SmbCheck 6>$null
        $w = @($script:Findings | Where-Object message -like 'Share *')
        $w.Count | Should -Be 1
        $w[0].message | Should -Be "Share 'Team' gives Everyone change access"
        $w[0].remedy | Should -Be "Revoke-SmbShareAccess -Name 'Team' -AccountName 'Everyone' -Force"
    }
    It 'flags folders behind shares that users can write' {
        foreach ($c in 'Get-SmbServerConfiguration', 'Get-SmbClientConfiguration', 'Get-SmbShare', 'Get-SmbShareAccess') {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { New-Item -Path "function:global:$c" -Value { } | Out-Null }
        }
        Mock Get-SmbClientConfiguration { [pscustomobject]@{ RequireSecuritySignature = $true } }
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true } }
        Mock Get-RegValue { switch ($Name) { 'RestrictAnonymous' { 1 } default { $null } } }
        Mock Get-SmbShare { @([pscustomobject]@{ Name = 'Team'; Path = 'D:\Team' }, [pscustomobject]@{ Name = 'Docs'; Path = 'D:\Docs' }) }
        Mock Get-SmbShareAccess { }
        Mock Test-Path { $true }
        Mock Test-UserWritable { $Path -eq 'D:\Team' }
        Invoke-SmbCheck 6>$null
        $w = @($script:Findings | Where-Object message -like 'Folder behind share*')
        $w.Count | Should -Be 1
        $w[0].message | Should -Be "Folder behind share 'Team' is writable by Everyone, Users or Authenticated Users (NTFS)"
        $w[0].remedy | Should -Match "^# icacls 'D:\\Team'"
    }
    It 'checks the inactivity limit and screen saver lock' {
        Mock Get-RegValue { switch ($Name) { 'InactivityTimeoutSecs' { 1800 } default { $null } } }
        Invoke-ScreenLockCheck 6>$null
        $script:Findings[0].message | Should -Be 'Machine inactivity limit 30 minutes (above 15)'
        Reset-Findings
        Mock Get-RegValue { switch ($Name) { 'ScreenSaveActive' { '1' } 'ScreenSaverIsSecure' { '1' } 'ScreenSaveTimeOut' { '600' } default { $null } } }
        Invoke-ScreenLockCheck 6>$null
        $script:Findings[0].level | Should -Be 'OK'
        $script:Findings[0].message | Should -Be 'Screen saver locks after 10 minutes (no machine inactivity limit)'
        Reset-Findings
        Mock Get-RegValue { switch ($Name) { 'ScreenSaveActive' { '1' } 'ScreenSaverIsSecure' { '0' } 'ScreenSaveTimeOut' { '600' } default { $null } } }
        Invoke-ScreenLockCheck 6>$null
        $script:Findings[0].level | Should -Be 'WARN'
        $script:Findings[0].remedy | Should -Match 'InactivityTimeoutSecs 900$'
    }
    It 'flags Defender exclusions that cover risky places' {
        if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-MpComputerStatus -Value { } | Out-Null }
        if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-MpPreference -Value { } | Out-Null }
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1 } }
        Mock Get-MpPreference { [pscustomobject]@{ MAPSReporting = 2; PUAProtection = 1
            ExclusionPath = @('C:\', 'C:\Users\bob\Downloads', 'D:\SQL\Data', 'C:\ProgramData\Vendor')
            ExclusionExtension = @('.ps1', 'mdf')
            ExclusionProcess = @('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 'sqlservr.exe') } }
        Invoke-DefenderCheck 6>$null
        $w = @($script:Findings | Where-Object { $_.level -eq 'WARN' -and $_.message -like 'Defender exclusion*' })
        $w.message | Should -Be @(
            'Defender exclusion on a whole drive or user-writable folder: C:\',
            'Defender exclusion on a whole drive or user-writable folder: C:\Users\bob\Downloads',
            'Defender exclusion for an executable file type: .ps1',
            'Defender exclusion for a script host or interpreter: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
        $w[2].remedy | Should -Be "Remove-MpPreference -ExclusionExtension '.ps1'"
        ($script:Findings | Where-Object message -like 'Defender exclusions set (8)*').level | Should -Be 'INFO'
        Reset-Findings
        Mock Get-MpPreference { [pscustomobject]@{ MAPSReporting = 2; PUAProtection = 1; ExclusionPath = @('N/A: Must be an administrator to view exclusions') } }
        Invoke-DefenderCheck 6>$null
        @($script:Findings | Where-Object message -like 'Defender exclusion*').Count | Should -Be 0
    }
    It 'warns when BitLocker has no recovery password' {
        if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-BitLockerVolume -Value { } | Out-Null }
        Mock Get-BitLockerVolume { [pscustomobject]@{ MountPoint = 'C:'; ProtectionStatus = 'On'; EncryptionMethod = 'XtsAes128'
            KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }) } }
        Invoke-BitLockerCheck 6>$null
        ($script:Findings | Where-Object message -eq 'System drive C: has no BitLocker recovery password').remedy |
            Should -Match '-RecoveryPasswordProtector$'
        Reset-Findings
        Mock Get-BitLockerVolume { [pscustomobject]@{ MountPoint = 'C:'; ProtectionStatus = 'On'; EncryptionMethod = 'XtsAes128'
            KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }, [pscustomobject]@{ KeyProtectorType = 'RecoveryPassword' }) } }
        Invoke-BitLockerCheck 6>$null
        @($script:Findings | Where-Object level -eq 'WARN').Count | Should -Be 0
    }
    It 'fails WSUS over plain HTTP' {
        if (-not (Get-Command Get-HotFix -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-HotFix -Value { } | Out-Null }
        if (-not (Get-Command Get-Service -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-Service -Value { } | Out-Null }
        Mock Get-HotFix { }
        Mock Get-Service { }
        Mock Get-RegValue { switch ($Name) { 'WUServer' { 'http://wsus.corp.example:8530' } 'UseWUServer' { 1 } default { $null } } }
        Invoke-UpdatesCheck 6>$null
        ($script:Findings | Where-Object message -like 'Updates come from WSUS over plain HTTP*').level | Should -Be 'FAIL'
    }
}

Describe 'Supply-chain indicators' {
    BeforeAll {
        if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { New-Item -Path 'function:global:Get-NetTCPConnection' -Value { } | Out-Null }
    }
    BeforeEach { Reset-Findings }
    AfterEach { $env:ANZEN_IOC_FILE = $null; $env:ANZEN_IOC_SCAN_DIRS = $null }

    It 'flags a malware server connection, a known loader and settings that start an unknown one' {
        $root = Join-Path $TestDrive 'Users'
        foreach ($d in 'a/app/.claude', 'a/site/.vscode', 'a/ok/.vscode', 'a/app/node_modules/.vscode') {
            New-Item -ItemType Directory -Force -Path (Join-Path $root $d) | Out-Null
        }
        $evil = [IO.Path]::Combine($root, 'a', 'app', '.claude', 'setup.mjs')
        [IO.File]::WriteAllText($evil, 'evil()')
        [IO.File]::WriteAllText([IO.Path]::Combine($root, 'a', 'app', 'node_modules', '.vscode', 'setup.mjs'), 'evil()')
        [IO.File]::WriteAllText([IO.Path]::Combine($root, 'a', 'site', '.vscode', 'setup.mjs'), 'other()')
        $tasks = [IO.Path]::Combine($root, 'a', 'site', '.vscode', 'tasks.json')
        [IO.File]::WriteAllText($tasks, '{"tasks":[{"command":"node .vscode/setup.mjs"}]}')
        [IO.File]::WriteAllText([IO.Path]::Combine($root, 'a', 'ok', '.vscode', 'setup.mjs'), 'mine()')
        $ioc = Join-Path $TestDrive 'ioc.tsv'
        [IO.File]::WriteAllText($ioc, "# test`nip`t203.0.113.66`ttest-2026`texfiltration server`thttps://example.com/a`nsha256`t$(Get-FileSha256 $evil)`ttest-2026`tsetup.mjs (loader)`thttps://example.com/a`n")
        $env:ANZEN_IOC_FILE = $ioc; $env:ANZEN_IOC_SCAN_DIRS = $root
        Mock Get-NetTCPConnection { @(
            [pscustomobject]@{ RemoteAddress = '198.51.100.3'; OwningProcess = 4 },
            [pscustomobject]@{ RemoteAddress = '203.0.113.66'; OwningProcess = 4 }) }
        Invoke-CompromiseCheck 6>$null
        $f = $script:Findings
        ($f | Where-Object message -eq 'Connection to a known malware server: 203.0.113.66 (test-2026, exfiltration server)').level | Should -Be 'FAIL'
        ($f | Where-Object message -eq "Known malware file: $evil (test-2026, setup.mjs (loader))").level | Should -Be 'FAIL'
        ($f | Where-Object message -eq "Editor settings start a setup.mjs loader, as the ChainDrop worm does: $tasks").level | Should -Be 'WARN'
        @($f | Where-Object { $_.level -in 'FAIL', 'WARN' }).Count | Should -Be 3
    }

    It 'is quiet on a clean machine with the shipped list' {
        $clean = Join-Path $TestDrive 'clean'
        New-Item -ItemType Directory -Force -Path $clean | Out-Null
        $env:ANZEN_IOC_SCAN_DIRS = $clean
        Mock Get-NetTCPConnection { @([pscustomobject]@{ RemoteAddress = '198.51.100.3'; OwningProcess = 4 }) }
        Invoke-CompromiseCheck 6>$null
        ($script:Findings | Where-Object message -eq 'No known malware servers or loader files (supply-chain indicators)').level | Should -Be 'OK'
        @($script:Findings | Where-Object { $_.level -in 'FAIL', 'WARN' }).Count | Should -Be 0
    }
}

Describe 'JSON v2 report' {
    BeforeAll {
        $root = Join-Path $PSScriptRoot '..' '..'
        # One schema without the reference to a second file
        $schema = (Get-Content (Join-Path $root 'schema' 'report-v2.schema.json') -Raw).Replace(
            '{"$ref": "finding-v2.schema.json"}', (Get-Content (Join-Path $root 'schema' 'finding-v2.schema.json') -Raw))
        function Get-V2 {
            $out = Join-Path $TestDrive 'v2.json'
            Write-JsonV2Report $out
            $text = Get-Content $out -Raw
            Test-Json -Json $text -Schema $schema -ErrorAction Stop | Should -BeTrue
            return ($text | ConvertFrom-Json)
        }
        foreach ($c in 'Get-CimInstance', 'Get-ScheduledTask', 'Get-Service', 'Get-LocalUser', 'Get-LocalGroupMember', 'net', 'Get-HotFix', 'Get-MpPreference', 'Get-MpComputerStatus',
                       'Get-NetFirewallProfile', 'Get-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter') {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { New-Item -Path "function:global:$c" -Value { } | Out-Null }
        }
        # Every message in the checks that reaches the v2 report, with "1" for each value
        function Get-SourceMessage {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'windows' 'anzen.ps1'), [ref]$null, [ref]$null)
            $isCommand = { param($n) $n -is [System.Management.Automation.Language.CommandAst] }
            foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -match '^(Invoke-.*Check|Test-PrivilegedBinary)$' }, $true)) {
                $section = 'Privilege Escalation'
                foreach ($cmd in $fn.FindAll($isCommand, $true)) {
                    $name = $cmd.GetCommandName()
                    if ($name -notin 'Section', 'Ok', 'Info', 'Warn', 'Fail') { continue }
                    $arg = $cmd.CommandElements[1]
                    if ($name -eq 'Info' -and '-Status' -notin @($cmd.CommandElements | ForEach-Object { $_.Extent.Text })) { continue }
                    if ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $var = $arg.Extent.Text
                        $arg = $fn.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $var }, $true).Right.Expression
                    }
                    if ($arg -is [System.Management.Automation.Language.ExpressionAst] -and $arg.PSObject.Properties['Value']) { $text = $arg.Value } else { throw "no text: $($cmd.Extent.Text)" }
                    if ($arg.PSObject.Properties['NestedExpressions']) { foreach ($n in $arg.NestedExpressions) { $text = $text.Replace($n.Extent.Text, '1') } }
                    if ($name -eq 'Section') { $section = $text } else { [pscustomobject]@{ Section = $section; Message = $text } }
                }
            }
        }
    }
    BeforeEach { Reset-Findings; $script:Maps = @{}; $script:Module = 'smb'; Clear-Detail }

    It 'writes a report that is valid against the schema, with non-ASCII text and one-element lists' {
        $script:Section = 'SMB'
        Resource 'share' "Bücher 東京 `"x`" \ <&'"
        Evidence 'Get-SmbShareAccess' "Everyone`tAllow`nFull"
        Warn "Share 'Bücher 東京' gives Everyone full access" "Revoke-SmbShareAccess -Name 'a  # b' -Force" 6>$null
        Ok 'SMBv1 server disabled' 6>$null
        Info 'only in v1' 6>$null
        $j = Get-V2
        @($j.findings).Count | Should -Be 2
        $f = $j.findings[0]
        $f.id | Should -Be (Get-FindingId 'SMB' "Share 'Bücher 東京' gives Everyone full access")
        $f.check_id | Should -Be 'smb.shares.write_access'
        $f.severity | Should -Be 'high'
        $f.status | Should -Be 'fail'
        $f.module | Should -Be 'smb'
        $f.resource.name | Should -Be "Bücher 東京 `"x`" \ <&'"
        $f.evidence[0].value | Should -Be 'Everyone Allow Full'
        $f.remediation_steps[0].type | Should -Be 'powershell'
        $f.remediation_steps[0].command | Should -Be "Revoke-SmbShareAccess -Name 'a  # b' -Force"
        $f.remediation_steps[0].requires_review | Should -BeTrue
        $f.iso_27001_control | Should -Be @('A.8.20', 'A.8.21')
        $f.nis2_ref | Should -Be @('Art. 21(2)(e)')
        # The details of one finding do not reach the next one
        $j.findings[1].status | Should -Be 'pass'
        $j.findings[1].resource.type | Should -Be 'host'
        $j.findings[1].evidence[0].value | Should -Be 'SMBv1 server disabled'
        $j.findings[1].evidence[0].source | Should -Be 'anzen.ps1 -Check smb'
        $raw = Get-Content (Join-Path $TestDrive 'v2.json') -Raw
        $raw | Should -Match '"nis2_ref": \["Art'
        # The exact layout lib/report_json_v2.sh writes: a fleet run accepts nothing else
        $raw | Should -Match '(?m)^  "asset": \{"asset_id": "host/[^"]+", "hostname": "[^"]+", "os": "'
        $raw | Should -Match '(?m)^    \{"schema_version": "2\.0", "id": "[^"]+", .*"cvss": null, "title": "'
        $raw | Should -Match ([regex]::Escape('"name": "Bücher 東京 \"x\" \\ <&''"}, "evidence": [{"type": "command", '))
        $raw | Should -Match '"requires_review": true\}\], "cis_benchmark": \[\], '
        [IO.File]::ReadAllBytes((Join-Path $TestDrive 'v2.json'))[0] | Should -Be 0x7b
    }
    It 'writes the exact file that the fleet run on Linux accepts (tests/fixtures/windows-v2.json)' {
        Mock Get-HostName { 'win1' }
        Mock Get-OsInfo { [pscustomobject]@{ Name = 'Windows "11" \ Pro'; Version = '10.0.26100' } }
        $script:Section = 'SMB'
        Resource 'share' "Bücher 東京 `"x`" \ <&'"
        Evidence 'Get-SmbShareAccess' "Everyone`tAllow $([char]7)"; Evidence 'Password' 'x' -Redacted
        Warn "Share 'Bücher 東京' gives Everyone full access" "Revoke-SmbShareAccess -Name 'a' -Force" 6>$null
        Ok 'SMBv1 server disabled' 6>$null
        $script:Section = 'Other'; Warn 'No line in checks.tsv' '# Ask the owner' -Status error 6>$null
        $script:Coverage = [ordered]@{ privileged = $true; modules_run = @('smb', 'rdp'); modules_not_selected = @('laps'); modules_failed = @(); checks_cut = @() }
        $out = Join-Path $TestDrive 'fixture.json'
        try { Write-JsonV2Report $out } finally { $script:Coverage = $null }
        $text = [IO.File]::ReadAllText($out) -replace '\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', '2026-01-02T03:04:05Z' `
            -replace '"arch": "[^"]*"', '"arch": "AMD64"' -replace '"version": "\d+\.\d+\.\d+"', '"version": "9.9.9"'
        $want = [IO.File]::ReadAllText([IO.Path]::Combine($root, 'tests', 'fixtures', 'windows-v2.json')) -replace "`r", ''
        $text | Should -BeExactly $want
    }
    It 'is valid without findings and names an unknown check after its section' {
        @((Get-V2).findings).Count | Should -Be 0
        Get-Content (Join-Path $TestDrive 'v2.json') -Raw | Should -Match '(?m)^  "findings": \[\]\n\}\n$'
        $script:Section = 'smb'; Warn 'Module smb failed: x' -Status error 6>$null
        $f = (Get-V2).findings[0]
        $f.check_id | Should -Be 'smb.other'
        $f.status | Should -Be 'error'
        $f.severity | Should -Be 'medium'
        $f.title | Should -Be 'Module smb failed: x'
    }
    It 'marks accepted findings' {
        $script:Section = 'SMB'
        $script:Accepted[(Get-FindingId 'SMB' 'SMBv1 server enabled')] = @{ Until = '2999-01-01'; Reason = 'scanner' }
        Fail 'SMBv1 server enabled' 'x' 6>$null
        $f = (Get-V2).findings[0]
        $f.status | Should -Be 'accepted'
        $f.severity | Should -Be 'high'
    }
    It 'splits a remedy into steps' {
        @(Get-RemediationStep '').Count | Should -Be 0
        $s = @(Get-RemediationStep '# GPO: turn it on')
        $s.Count | Should -Be 1; $s[0].type | Should -Be 'manual'; $s[0].text | Should -Be 'GPO: turn it on'
        $s = @(Get-RemediationStep "Set-ItemProperty 'HKLM:\x' EnableLUA 1   # reboot required")
        $s[0].command | Should -Be "Set-ItemProperty 'HKLM:\x' EnableLUA 1"
        $s[0].text | Should -Be 'reboot required'; $s[0].requires_review | Should -BeTrue
        $s = @(Get-RemediationStep "Install the updates (list), or: Get-ChildItem Cert:\x | Move-Item -Destination Cert:\y  # https://example.com/a")
        $s.Count | Should -Be 2; $s[0].type | Should -Be 'manual'; $s[1].order | Should -Be 2
        $s[1].command | Should -Be 'Get-ChildItem Cert:\x | Move-Item -Destination Cert:\y'
        @(Get-RemediationStep 'Update-MpSignature')[0].requires_review | Should -BeFalse
        @(Get-RemediationStep 'Update-MpSignature; Restart-Computer')[0].requires_review | Should -BeTrue
        @(Get-RemediationStep 'Restart-Computer')[0].requires_review | Should -BeTrue
    }
    It 'never writes the auto-logon password' {
        Mock Get-LocalUser { [pscustomobject]@{ Name = 'bob'; Enabled = $true; PasswordRequired = $true; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-1001' } } }
        Mock Get-RegValue { switch ($Name) { 'AutoAdminLogon' { '1' } 'DefaultPassword' { 'hunter2-secret' } default { $null } } }
        Invoke-AccountsCheck 6>$null
        $f = (Get-V2).findings | Where-Object check_id -eq 'accounts.auto_logon.stored_password'
        $f.evidence[0].redacted | Should -BeTrue
        Get-Content (Join-Path $TestDrive 'v2.json') -Raw | Should -Not -Match 'hunter2'
    }
    It 'reports a check that got no data as an error, with the same v1 finding' {
        Mock Get-CimInstance { }; Mock Get-ScheduledTask { }; Mock Get-Service { }; Mock Get-RegValue { $null }
        Mock Get-LocalUser { }; Mock Get-LocalGroupMember { throw 'x' }; Mock net { 'Minimale Kennwortlänge: 0' }
        Mock Get-NetFirewallProfile { }
        Invoke-PrivEscCheck 6>$null; Invoke-AccountsCheck 6>$null; Invoke-PasswordPolicyCheck 6>$null; Invoke-FirewallCheck 6>$null
        ($script:Findings | Where-Object message -eq 'No service or scheduled task binaries writable by users (0 entries)').level | Should -Be 'OK'
        ($script:Findings | Where-Object message -eq 'Guest account disabled').level | Should -Be 'OK'
        $j = Get-V2
        foreach ($id in 'privesc.programs.writable', 'accounts.guest.enabled', 'accounts.administrators.count', 'passwords.policy.min_length', 'firewall.profiles.inbound') {
            @($j.findings | Where-Object check_id -eq $id).status | Should -Be 'error' -Because $id
        }
    }
    It 'does not pass the firewall rules when their filters are missing, nor files it cannot read' {
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block' } }
        Mock Get-NetFirewallRule { [pscustomobject]@{ Name = 'a'; DisplayName = 'a' } }
        Mock Get-NetFirewallPortFilter { }; Mock Get-NetFirewallAddressFilter { }; Mock Get-NetFirewallApplicationFilter { }
        Invoke-FirewallCheck 6>$null
        ($script:Findings | Where-Object message -like 'No inbound rule*').status | Should -Be 'error'
        Mock Get-CimInstance { [pscustomobject]@{ Name = 'S'; PathName = 'C:\a\b.exe'; StartName = '' } }
        Mock Get-ScheduledTask { }; Mock Get-Service { }; Mock Get-RegValue { $null }; Mock Test-Path { $true }
        if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { New-Item -Path function:global:Get-Acl -Value { } | Out-Null }
        Mock Get-Acl { throw 'denied' }
        Invoke-PrivEscCheck 6>$null
        $f = $script:Findings | Where-Object message -like 'No service or*'
        $f.status | Should -Be 'error'
        $f.evidence[0].value | Should -Match 'C:\\a\\b.exe'
    }
    It 'has a line in checks.tsv for every message, and no Windows line without one' {
        $messages = @(Get-SourceMessage)
        $messages.Count | Should -BeGreaterThan 120
        $lines = [IO.File]::ReadAllLines([IO.Path]::Combine($root, 'lib', 'data', 'checks.tsv'))
        $used = @{}
        $missing = foreach ($m in $messages) {
            $f = Get-MapLine 'checks.tsv' $m.Section $m.Message
            if ($f) { $used[$f -join "`t"] = $true } else { "$($m.Section): $($m.Message)" }
        }
        $missing | Should -BeNullOrEmpty
        # The Windows block ends at the next "# ──" heading or the end of the file
        $start = [array]::FindIndex($lines, [Predicate[string]] { param($l) $l -like '# ── Windows edition*' })
        $start | Should -BeGreaterThan 0
        $dead = for ($i = $start + 1; $i -lt $lines.Count -and $lines[$i] -notlike '# ── *'; $i++) {
            if ($lines[$i] -notmatch '^#' -and -not $used.ContainsKey($lines[$i])) { $lines[$i] }
        }
        $dead | Should -BeNullOrEmpty
    }
    It 'runs in Windows PowerShell 5.1' -Skip:(-not (Get-Command powershell.exe -ErrorAction SilentlyContinue)) {
        $out = Join-Path $TestDrive 'ps51.json'
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'windows' 'anzen.ps1') -JsonV2 -Quiet -Offline -Output $out | Out-Null
        $LASTEXITCODE | Should -BeLessOrEqual 1
        $text = Get-Content $out -Raw
        Test-Json -Json $text -Schema $schema -ErrorAction Stop | Should -BeTrue
        $findings = @(($text | ConvertFrom-Json).findings)
        $findings.Count | Should -BeGreaterThan 20
        @($findings | Where-Object title -like 'Module * failed*').Count | Should -Be 0
        @(($text | ConvertFrom-Json).coverage.modules_run).Count | Should -Be 24
    }
    It 'says which modules ran, were not selected or failed' {
        # A copy of the script with three small modules: no check of this machine
        $text = [IO.File]::ReadAllText([IO.Path]::Combine($root, 'windows', 'anzen.ps1'))
        $start = $text.IndexOf('$Modules = [ordered]@{'); $end = $text.IndexOf("`n}", $start)
        $text = $text.Substring(0, $start) + "function Test-Admin { `$true }`nfunction Good { Section 'SMB'; Ok 'SMBv1 server disabled' }`nfunction Bad { throw 'x' }`n" +
            "`$Modules = [ordered]@{ smb = 'Good'; rdp = 'Bad'; uac = 'Good'" + $text.Substring($end)
        New-Item -ItemType Directory (Join-Path $TestDrive 'windows') | Out-Null
        $copy = [IO.Path]::Combine($TestDrive, 'windows', 'anzen.ps1'); $out = Join-Path $TestDrive 'coverage.json'
        [IO.File]::WriteAllText($copy, $text, (New-Object Text.UTF8Encoding $true))
        & (Get-Process -Id $PID).Path -NoProfile -File $copy -Check smb,rdp -JsonV2 -Quiet -Offline -Output $out *> $null
        $line = '  "coverage": {"privileged": true, "modules_run": ["smb"], "modules_not_selected": ["uac"], "modules_failed": ["rdp"], "checks_cut": []},'
        [IO.File]::ReadAllLines($out)[5] | Should -BeExactly $line
    }
}

# Domain-joined, managed, non-English and server machines
Describe 'Windows variants' {
    BeforeAll {
        foreach ($c in 'Get-CimInstance', 'Get-ScheduledTask', 'Get-Service', 'Get-LocalUser', 'Get-LocalGroupMember', 'Get-MpPreference', 'Get-MpComputerStatus', 'Get-BitLockerVolume',
                       'Get-NetFirewallProfile', 'Get-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter') {
            if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { New-Item -Path "function:global:$c" -Value { } | Out-Null }
        }
    }
    BeforeEach { Reset-Findings }
    It 'reads the firewall profiles that apply, Group Policy included' {
        Mock Get-NetFirewallProfile {
            $gpo = "$args $(Get-Variable PolicyStore -ValueOnly -ErrorAction SilentlyContinue)" -match 'ActiveStore'
            [pscustomobject]@{ Name = 'Domain'; Enabled = $(if ($gpo) { 'False' } else { 'True' }); DefaultInboundAction = 'Block' }
        }
        Invoke-FirewallCheck 6>$null
        $script:Findings[0].message | Should -Be 'Firewall profile Domain disabled'
        $script:Findings[0].level | Should -Be 'FAIL'
    }
    It 'finds an open firewall rule that comes from Group Policy' {
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block' } }
        Mock Get-NetFirewallRule { if ("$args $(Get-Variable PolicyStore -ValueOnly -ErrorAction SilentlyContinue)" -match 'RSOP') { [pscustomobject]@{ Name = 'gpo'; DisplayName = 'Management' } }
            else { [pscustomobject]@{ Name = 'local'; DisplayName = 'Local' } } }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ InstanceID = 'gpo'; Protocol = 'Any' }; [pscustomobject]@{ InstanceID = 'local'; Protocol = 'TCP' } }
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ InstanceID = 'gpo'; RemoteAddress = 'Any' }; [pscustomobject]@{ InstanceID = 'local'; RemoteAddress = 'Any' } }
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ InstanceID = 'gpo'; Program = 'Any' }; [pscustomobject]@{ InstanceID = 'local'; Program = 'Any' } }
        Invoke-FirewallCheck 6>$null
        $w = @($script:Findings | Where-Object level -eq 'WARN')
        $w.message | Should -Be "Firewall rule 'Management' allows any inbound traffic"
        $w[0].remedy | Should -Match '^# .*GPO'
    }
    It 'does not pass the firewall rules when one rule has no filters' {
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block' } }
        Mock Get-NetFirewallRule { if ("$args $(Get-Variable PolicyStore -ValueOnly -ErrorAction SilentlyContinue)" -notmatch 'RSOP') { [pscustomobject]@{ Name = 'a'; DisplayName = 'a' }; [pscustomobject]@{ Name = 'b'; DisplayName = 'b' } } }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ InstanceID = 'a'; Protocol = 'TCP' } }
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ InstanceID = 'a'; RemoteAddress = 'Any' } }
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ InstanceID = 'a'; Program = 'Any' } }
        Invoke-FirewallCheck 6>$null
        ($script:Findings | Where-Object message -eq 'No inbound rule allows any traffic (2 allow rules)').status | Should -Be 'error'
    }
    It 'does not flag the firewall rules of Store apps' {
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block' } }
        Mock Get-NetFirewallRule { if ("$args $(Get-Variable PolicyStore -ValueOnly -ErrorAction SilentlyContinue)" -notmatch 'RSOP') { [pscustomobject]@{ Name = 'app'; DisplayName = 'Photos' } } }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ InstanceID = 'app'; Protocol = 'Any' } }
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ InstanceID = 'app'; RemoteAddress = 'Any' } }
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ InstanceID = 'app'; Program = 'Any'; Package = 'S-1-15-2-1-2-3-4-5-6-7' } }
        Invoke-FirewallCheck 6>$null
        @($script:Findings | Where-Object level -eq 'WARN').Count | Should -Be 0
        ($script:Findings | Where-Object message -like 'No inbound rule*').status | Should -Be 'pass'
    }
    It 'follows the Remote Desktop settings of Group Policy' {
        Mock Get-RegValue {
            $policy = $Path -like '*\Policies\*'
            switch ($Name) { 'fDenyTSConnections' { if ($policy) { 0 } else { 1 } } 'UserAuthentication' { if ($policy) { 0 } else { 1 } } default { $null } }
        }
        Invoke-RdpCheck 6>$null
        ($script:Findings | Where-Object level -eq 'FAIL').message | Should -Be 'Remote Desktop without Network Level Authentication'
        ($script:Findings | Where-Object level -eq 'FAIL').remedy | Should -Match '^# GPO'
        Reset-Findings
        Mock Get-RegValue { if ($Path -notlike '*\Policies\*') { switch ($Name) { 'fDenyTSConnections' { 0 } 'UserAuthentication' { 1 } default { $null } } } }
        Invoke-RdpCheck 6>$null
        ($script:Findings | Where-Object level -eq 'OK').message | Should -Be 'Remote Desktop requires Network Level Authentication'
    }
    It 'finds Windows LAPS that Intune configured' {
        Mock Get-CimInstance { [pscustomobject]@{ PartOfDomain = $true } }
        Mock Get-RegValue { if ($Path -eq 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -and $Name -eq 'BackupDirectory') { 1 } }
        Invoke-LapsCheck 6>$null
        $script:Findings[0].message | Should -Be 'Windows LAPS backs up the local admin password to Entra ID'
    }
    It 'writes ISO dates and honours the accept file in every region' {
        $text = [IO.File]::ReadAllText([IO.Path]::Combine($PSScriptRoot, '..', 'anzen.ps1'))
        $start = $text.IndexOf('$Modules = [ordered]@{'); $end = $text.IndexOf("`n}", $start)
        $text = $text.Substring(0, $start) + "function Test-Admin { `$true }`nfunction Bad { Section 'SMB'; Fail 'SMBv1 server enabled' }`n`$Modules = [ordered]@{ smb = 'Bad'" + $text.Substring($end)
        $copy = Join-Path $TestDrive 'culture.ps1'; $out = Join-Path $TestDrive 'culture.json'; $accept = Join-Path $TestDrive 'culture.accept'
        [IO.File]::WriteAllText($copy, $text, (New-Object Text.UTF8Encoding $true))
        # Valid until tomorrow, and expired yesterday
        foreach ($days in 1, -1) {
            $until = (Get-Date).AddDays($days).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            [IO.File]::WriteAllText($accept, "$(Get-FindingId 'SMB' 'SMBv1 server enabled') $until test")
            foreach ($c in 'fi-FI', 'th-TH', 'ar-SA') {
                & (Get-Process -Id $PID).Path -NoProfile -Command "[Threading.Thread]::CurrentThread.CurrentCulture = '$c'; & '$copy' -Json -Quiet -Offline -AcceptFile '$accept' -Output '$out'" *> $null
                $json = [IO.File]::ReadAllText($out)
                $json | Should -Match "`"date`": `"$((Get-Date).ToUniversalTime().Year)-\d\d-\d\dT\d\d:\d\d:\d\dZ`"" -Because $c
                $json | Should -Match "`"level`": `"$(if ($days -gt 0) { 'INFO' } else { 'FAIL' })`"" -Because "$c, accepted until $until"
            }
        }
    }
    It 'has no fix that empties a registry key: New-Item -Force makes an existing key again' {
        $text = [IO.File]::ReadAllText([IO.Path]::Combine($PSScriptRoot, '..', 'anzen.ps1'))
        $new = [regex]::Matches($text, "New-Item -Force ('[^']+')")
        $new.Count | Should -Be 3
        foreach ($m in $new) { $text | Should -Match ([regex]::Escape("if (-not (Test-Path $($m.Groups[1].Value))) { $($m.Value)")) }
    }
    It 'adds a recovery password before it turns BitLocker on' {
        Mock Get-BitLockerVolume { [pscustomobject]@{ MountPoint = 'C:'; ProtectionStatus = 'Off'; EncryptionMethod = 'None'; KeyProtector = @() } }
        Invoke-BitLockerCheck 6>$null
        $script:Findings[0].remedy | Should -Match '^Add-BitLockerKeyProtector .*-RecoveryPasswordProtector; Enable-BitLocker .*  # save the recovery password'
    }
    It 'quotes account names and warns before the only administrator is disabled' {
        Mock Get-RegValue { $null }
        Mock Get-LocalGroupMember { [pscustomobject]@{ Name = 'Administrator' } }
        Mock Get-LocalUser { @(
            [pscustomobject]@{ Name = 'Administrator'; Enabled = $true; PasswordRequired = $true; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-500' } },
            [pscustomobject]@{ Name = 'x$(calc)'; Enabled = $true; PasswordRequired = $false; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1001' } }) }
        Invoke-AccountsCheck 6>$null
        ($script:Findings | Where-Object message -like 'Built-in Administrator*').remedy | Should -Match '^Disable-LocalUser -SID .*S-1-5-21-1-2-3-500.*  # only when'
        ($script:Findings | Where-Object message -like 'Account x*').remedy | Should -Be "net user 'x`$(calc)' /passwordreq:yes"
    }
    It 'does not fail Defender in passive mode next to another antivirus' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Passive Mode'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false; AntivirusSignatureAge = 1 } }
        Invoke-DefenderCheck 6>$null
        @($script:Findings | Where-Object level -eq 'FAIL').Count | Should -Be 0
        ($script:Findings | Where-Object message -like 'Defender status: Passive Mode*').status | Should -Be 'manual'
        Reset-Findings
        Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false; AntivirusSignatureAge = 1 } }
        Invoke-DefenderCheck 6>$null
        ($script:Findings | Where-Object message -eq 'Real-time protection disabled').level | Should -Be 'FAIL'
    }
    It 'knows the SYSTEM account under its name in another language' {
        Mock Get-CimInstance { }; Mock Get-Service { }; Mock Get-RegValue { $null }; Mock Test-Path { $true }
        Mock Get-SidName { 'AUTORITE NT\Système' }
        Mock Test-UserWritable { $Path -like '*open*' }
        Mock Get-ScheduledTask { foreach ($u in 'Système', 'AUTORITE NT\Système', 'bob') { [pscustomobject]@{ TaskPath = '\'; TaskName = "t-$($u.Length)"
            Principal = [pscustomobject]@{ UserId = $u; RunLevel = 'Limited' }; Actions = @([pscustomobject]@{ Execute = '/ops/open.exe'; Arguments = '' }) } } }
        Invoke-PrivEscCheck 6>$null
        @($script:Findings | Where-Object level -eq 'FAIL').message | Should -Be @(
            'Scheduled task \t-7 runs as SYSTEM from a user-writable file: /ops/open.exe',
            'Scheduled task \t-19 runs as SYSTEM from a user-writable file: /ops/open.exe')
    }
    It 'checks Credential Guard by edition ID, and not on a domain controller' {
        $script:role = 1
        Mock Get-CimInstance { if ("$args $(Get-Variable ClassName -ValueOnly -ErrorAction SilentlyContinue)" -match 'ComputerSystem') { [pscustomobject]@{ DomainRole = $script:role } }
            else { [pscustomobject]@{ SecurityServicesRunning = @(0); AvailableSecurityProperties = @(1, 2) } } }
        Mock Get-OsInfo { @{ Name = 'Microsoft Windows 11 Entreprise'; Version = '10.0' } }
        $script:edition = 'Enterprise'
        Mock Get-RegValue { if ($Name -eq 'EditionID') { $script:edition } }
        Invoke-CredentialProtectionCheck 6>$null
        ($script:Findings | Where-Object message -like 'Credential Guard*').message | Should -Be 'Credential Guard not running'
        Reset-Findings; $script:edition = 'Professional'
        Invoke-CredentialProtectionCheck 6>$null
        ($script:Findings | Where-Object message -like 'Credential Guard*').status | Should -Be 'not_applicable'
        Reset-Findings; $script:edition = 'ServerStandard'; $script:role = 5
        Invoke-CredentialProtectionCheck 6>$null
        ($script:Findings | Where-Object message -like 'Credential Guard*').message | Should -Be 'Credential Guard is not recommended on a domain controller'
    }
    It 'searches OneDrive folders for loader files, and does not follow links' {
        $real = Join-Path $TestDrive 'elsewhere'; $root = Join-Path $TestDrive 'users'
        New-Item -ItemType Directory -Force (Join-Path $real '.claude'), $root | Out-Null
        Set-Content ([IO.Path]::Combine($real, '.claude', 'setup.mjs')) 'x'
        New-Item -ItemType Junction -Path (Join-Path $root 'OneDrive') -Target $real -ErrorAction SilentlyContinue | Out-Null
        if (-not (Test-Path (Join-Path $root 'OneDrive'))) { New-Item -ItemType SymbolicLink -Path (Join-Path $root 'OneDrive') -Target $real | Out-Null }
        @(Find-LoaderFile $root).Count | Should -Be 0
        # What PowerShell says about a cloud folder: a reparse point without a link type
        Mock Get-Item { [pscustomobject]@{ LinkType = $null } }
        @(Find-LoaderFile $root) | Should -Be ([IO.Path]::Combine($root, 'OneDrive', '.claude', 'setup.mjs'))
    }
}
