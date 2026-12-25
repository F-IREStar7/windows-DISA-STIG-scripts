:: Windows Server 2022 STIGs

::High Severity
:: V-254466
:: Anonymous enumeration of SAM
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "RestrictAnonymousSAM" /t REG_DWORD /d 1 /f

:: V-254352
:: Autoplay for nonvolume devices
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer\" /v "NoAutoplayfornonVolume" /t REG_DWORD /d 1 /f

:: V-254381
:: WinRM basic authentication
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\" /v "AllowBasic" /t REG_DWORD /d 0 /f

:: V-254378
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\" /v "AllowBasic" /t REG_DWORD /d 0 /f

:: V-254353
:: Autorun behavior
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\" /v "NoAutorun" /t REG_DWORD /d 1 /f

:: V-254354
:: Autoplay
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\" /v "NoDriveTypeAutoRun" /t REG_DWORD /d 1 /f

:: V-254446
:: Blank passwords
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "LimitBlankPasswordUse" /t REG_DWORD /d 1 /f

:: V-254441
:: Credential Guard
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\" /v "LsaCfgFlags" /t REG_DWORD /d 1 /f

:: V-254374
:: Elevated installation
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer\" /v "AlwaysInstallElevated" /t REG_DWORD /d 0 /f

:: V-254465 and V-254467
:: Anonymous SID
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "restrictanonymoussam" /t REG_DWORD /d 1 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "restrictanonymous" /t REG_DWORD /d 1 /f

:: V-254475
:: Lan Manager authentication level
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "LmCompatibilityLevel" /t REG_DWORD /d 5 /f

:: V-254474
:: Storage of LAN Manager hash of passwords
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "NoLMHash" /t REG_DWORD /d 1 /f

:: V-254469
:: Anonymous access to pipes and shares
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\" /v "RestrictNullSessAccess" /t REG_DWORD /d 1 /f

:: Undisclosed ID
:: Undock without logon
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "undockwithoutlogon" /t REG_DWORD /d 0 /f

:: --------------------------------------------------
:: Medium Severity
:: V-254307, V-254306, 
auditpol.exe /set /subcategory:"Process Creation","Process Termination","DPAPI Activity","RPC Events","Plug and Play Events","Token Right Adjusted Events" /success:enable /failure:enable

:: V-254305, V-254304,V-254302
auditpol.exe /set /subcategory:"Computer Account Management","Security Group Management","Distribution Group Management","Application Group Management","Other Account Management Events","User Account Management" /success:enable /failure:enable

:: V-254303
auditpol /set /category:"System" /success:enable /failure:enable

:: V-254301, V-254309
auditpol /set /category:"Account Logon" /success:enable /failure:enable

:: V-254300
auditpol.exe /set /subcategory:"Credential Validation" /success:enable /failure:enable

:: V-254490
:: Zone information
reg add "HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments\" /v "SaveZoneInformation" /t REG_DWORD /d 2 /f

:: V-254411
auditpol.exe /set /subcategory:"Directory Service Access","Directory Service Changes","Directory Service Replication","Detailed Directory Service Replication" /success:enable /failure:enable

:: V-254417
:: Reset passwords
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "RefusePasswordChange" /t REG_DWORD /d 0 /f

:: V-254416
:: LDAP access signing
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\" /v "LDAPServerIntegrity" /t REG_DWORD /d 2 /f

:: V-254258
:: Expiring passwords
WMIC USERACCOUNT WHERE Name='administrator' SET PasswordExpires=TRUE

:: V-254257
:: Password requirement
net user administrator /passwordreq:yes

:: V-254317
auditpol /set /category:"Object Access" /success:enable /failure:enable

:: V-254429
:: Privileged tokens
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "LocalAccountTokenFilterPolicy" /t REG_DWORD /d 0 /f

:: V-254426
:: Enable accounts to be trusted for delegation
:: secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

:: V-254384
:: Power Shell Transcription
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\" /v "EnableTranscripting" /t REG_DWORD /d 1 /f

:: V-254383
:: Remote Desktop Configuration
:: Storage of RunAs credentials
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\" /v "DisableRunAs" /t REG_DWORD /d 1 /f

:: V-254382
:: Remote Desktop Configuration
:: Unencrypted traffic
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\" /v "DisableRunAs" /t REG_DWORD /d 1 /f

:: V-254380
:: Digest
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\" /v "AllowDigest" /t REG_DWORD /d 0 /f

:: V-254370
:: RSS feeds
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\" /v "DisableEnclosureDownload" /t REG_DWORD /d 1 /f

:: V-254360
:: Sufficiently sized log file
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\System\" /v "MaxSize" /t REG_DWORD /d 32768 /f

:: V-254431
:: Unauthorized RPC clients
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Rpc\" /v "RestrictRemoteClients" /t REG_DWORD /d 1 /f

:: V-254430
:: User enumeration
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System\" /v "EnumerateLocalUsers" /t REG_DWORD /d 0 /f

:: V-254433
:: Restrict remote connections to SAM
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "RestrictRemoteSAM" /t REG_SZ /d A;;RC;;;BA /f

:: V-254432
:: Caching logon credentials
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\" /v "CachedLogonsCount" /t REG_SZ /d 3 /f

:: V-254371
:: Disabling basic authentication
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\" /v "AllowBasicAuthInClear" /t REG_DWORD /d 0 /f

:: V-254339
:: Insecure logons to SMB
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\" /v "AllowInsecureGuestAuth" /t REG_DWORD /d 0 /f

:: V-254459
:: Smart card removal
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\" /v "scremoveoption" /t REG_SZ /d 2 /f

:: V-254333
:: Lock screen slide show
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Personalization\" /v "NoLockScreenSlideshow" /t REG_DWORD /d 1 /f

:: V-254334
:: WDigest
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest\" /v "NoLockScreenSlideshow" /t REG_DWORD /d 0 /f

:: V-254358
:: Sufficient application log size
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\" /v "MaxSize" /t REG_DWORD /d 32768 /f

:: V-254359
:: Sufficient security log size
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\" /v "MaxSize" /t REG_DWORD /d 196608 /f

:: V-254350
:: Authentication from sleep
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\" /v "ACSettingIndex" /t REG_DWORD /d 1 /f

:: V-254355
:: Administrator enumeration
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI\" /v "EnumerateAdministrators" /t REG_DWORD /d 0 /f

:: V-254356
:: Telemetry
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection\" /v "AllowTelemetry" /t REG_DWORD /d 0 /f

:: V-254444
:: Do manually

:: V-254442
:: Do manually

:: V-254443
:: Do manually

:: V-254449
:: Audit policy override
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "SCENoApplyLegacyAuditPolicy" /t REG_DWORD /d 1 /f

:: V-254375
:: Warn automatic downloads
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer\" /v "SafeForScripting" /t REG_DWORD /d 0 /f

:: V-254284
:: Secure Boot
:: Do manually

:: V-254283
:: UEFI mode
:: Do manually

:: V-254280
:: FTP no access to system drive
:: Do manually

:: V-254349
:: Authentication from sleep on battery
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\" /v "DCSettingIndex" /t REG_DWORD /d 1 /f

:: V-254348
:: Network selection interface
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System\" /v "DontDisplayNetworkSelectionUI" /t REG_DWORD /d 1 /f

:: V-254261
:: Software certificate installation files
:: Do manually

:: V-254343
:: Virtualization-based security
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\" /v "EnableVirtualizationBasedSecurity" /t REG_DWORD /d 1 /f

reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\" /v "RequirePlatformSecurityFeatures" /t REG_DWORD /d 3 /f

:: V-254342
:: Remote Desktop Configuration
:: Remote credential delegation
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\" /v "AllowProtectedCreds" /t REG_DWORD /d 1 /f

:: V-254341
:: CMD data to be included in process creation events
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\" /v "ProcessCreationIncludeCmdLine_Enabled" /t REG_DWORD /d 1 /f

:: V-254340
:: Share authentication and integrity
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths\" /v "\\*\NETLOGON" /t REG_SZ /d RequireMutualAuthentication=1, RequireIntegrity=1 /f

reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths\" /v "\\*\SYSVOL" /t REG_SZ /d RequireMutualAuthentication=1, RequireIntegrity=1 /f

:: V-254347
:: Printing over HTTP
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\" /v "DisableHTTPPrinting" /t REG_DWORD /d 1 /f

:: V-254346
:: Print driver packages over HTTP
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\" /v "DisableWebPnPDownload" /t REG_DWORD /d 1 /f

:: V-254345
:: GPO reprocessing
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\" /v "NoGPOListChanges" /t REG_DWORD /d 0 /f

:: V-254344
:: Boot driver identification
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Policies\EarlyLaunch\" /v "DriverLoadPolicy" /t REG_DWORD /d 8 /f

:: V-254456
:: Screen saver
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "InactivityTimeoutSecs" /t REG_DWORD /d 900 /f

:: V-254455
:: Session key
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "RequireStrongKey" /t REG_DWORD /d 1 /f

:: V-254453
:: Password reset
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "DisablePasswordChange" /t REG_DWORD /d 0 /f

:: V-254452
:: Signing secure channel data
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "SignSecureChannel" /t REG_DWORD /d 1 /f

:: V-254451
:: Encrypt secure channel data
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "SealSecureChannel" /t REG_DWORD /d 1 /f

:: V-254450
:: Encrypt and sign secure channel data
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\" /v "RequireSignOrSeal" /t REG_DWORD /d 1 /f

:: V-254267
:: Temporary user accounts
:: Do manually

:: V-254365
:: Remote password storage
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\" /v "DisablePasswordSaving" /t REG_DWORD /d 1 /f

:: V-254299
:: Even Viewer protection
:: Do manually
:: Set permissions

:: V-254298
:: Event log preventative access
:: Do manually

:: V-254297
:: Event log (security) preventative access
:: Do manually

:: V-254296
:: Event log (application) preventative access
:: Do manually

:: V-254369
:: Remote desktop configuration
:: Connection encryption
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\" /v "MinEncryptionLevel" /t REG_DWORD /d 3 /f

:: V-254368
:: Remote desktop configuration
:: Secure RPC communications
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\" /v "fEncryptRPCTraffic" /t REG_DWORD /d 1 /f

:: V-254277 and V-254276
:: SMBv1 protocol
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10\" /v "Start" /t REG_DWORD /d 4 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\" /v "SMB1" /t REG_DWORD /d 0 /f

:: V-254376
:: Automatic signin after system restart
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "DisableAutomaticRestartSignOn" /t REG_DWORD /d 1 /f

:: V-254377
:: Powershell block logging
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\" /v "EnableScriptBlockLogging" /t REG_DWORD /d 1 /f

:: V-254461, V-254464, V-254463, and V-254460
:: Digitally sign communications
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\" /v "EnableSecuritySignature" /t REG_DWORD /d 1 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\" /v "EnableSecuritySignature" /t REG_DWORD /d 1 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\" /v "RequireSecuritySignature" /t REG_DWORD /d 1 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\" /v "RequireSecuritySignature" /t REG_DWORD /d 1 /f

:: V-254372
:: Indexing encrypted files
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Windows Search\" /v "AllowIndexingEncryptedStoresOrItems" /t REG_DWORD /d 0 /f

:: V-254373
:: Changing installation options
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer\" /v "EnableUserControl" /t REG_DWORD /d 0 /f

:: V-254468
:: Everyone permission to anonymous users
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\" /v "EveryoneIncludesAnonymous" /t REG_DWORD /d 0 /f

:: V-254361
:: Smartscreen
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System\" /v "EnableSmartScreen" /t REG_DWORD /d 1 /f

:: V-254362
:: Data execution prevention
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer\" /v "NoDataExecutionPrevention" /t REG_DWORD /d 0 /f

:: V-254479
:: Private keys
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\" /v "ForceKeyProtection" /t REG_DWORD /d 2 /f

:: V-254478 and V-254477
:: Session security for NTLM SSP
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\" /v "NTLMMinServerSec" /t REG_DWORD /d 537395200 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\" /v "NTLMMinClientSec" /t REG_DWORD /d 537395200 /f

:: V-254367
:: Remote Desktop Configuration
:: Password protected connections
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\" /v "fPromptForPassword" /t REG_DWORD /d 1 /f

:: V-254366
:: Remote Desktop Configuration
:: Drive redirection
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\" /v "fDisableCdm" /t REG_DWORD /d 1 /f

:: V-254476
:: LDAP client signing
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LDAP\" /v "LDAPClientIntegrity" /t REG_DWORD /d 1 /f

:: V-254471
:: Fallback to null session
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA\MSV1_0\" /v "allownullsessionfallback" /t REG_DWORD /d 0 /f

:: V-254470
:: NTLM authentication
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA\" /v "UseMachineId" /t REG_DWORD /d 1 /f

:: V-254473
:: Kerberos encryption
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\" /v "SupportedEncryptionTypes" /t REG_DWORD /d 2147483640 /f

:: V-254472
:: PKU2U authentication
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA\pku2u\" /v "AllowOnlineID" /t REG_DWORD /d 0 /f


:: V-254379
:: WinRM
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\" /v "AllowUnencryptedTraffic" /t REG_DWORD /d 0 /f

:: V-254462
:: Third-party SMB
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\" /v "EnablePlainTextPassword" /t REG_DWORD /d 0 /f

:: V-254480
:: FIPS
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy\" /v "Enabled" /t REG_DWORD /d 1 /f

:: V-254482
:: UAC approval mode
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "FilterAdministratorToken" /t REG_DWORD /d 1 /f

:: V-254483
:: UIAcess applications
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "EnableUIADesktopToggle" /t REG_DWORD /d 0 /f

:: V-254485
:: Requests for elevation
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "ConsentPromptBehaviorUser" /t REG_DWORD /d 0 /f

:: V-254486
:: Application installation detection
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "EnableInstallerDetection" /t REG_DWORD /d 1 /f

:: V-254487
:: UIAccess application elevation
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "EnableSecureUIAPaths" /t REG_DWORD /d 1 /f

:: V-254488
:: UAC Admin approval mode
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "EnableLUA" /t REG_DWORD /d 1 /f

:: V-254489
:: UAC virtualization
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "EnableVirtualization" /t REG_DWORD /d 1 /f

:: V-254484
:: Administrator consent
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\" /v "ConsentPromptBehaviorAdmin" /t REG_DWORD /d 2 /f

:: V-254279
:: FTP anonymous logins
:: Do manually

:: V-254364
:: File explorer shell protocol
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\" /v "PreXPSP2ShellProtocolBehavior" /t REG_DWORD /d 0 /f


:: --------------------------------------------------
:: Low-Severity
:: V-254338
:: NetBIOS name release requests
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netbt\Parameters\" /v "NoNameReleaseOnDemand" /t REG_DWORD /d 1 /f

:: V-254336 and V-254335
:: Source routing
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\" /v "DisableIPSourceRouting" /t REG_DWORD /d 2 /f
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\" /v "DisableIPSourceRouting" /t REG_DWORD /d 2 /f

:: V-254337
:: ICMP redirects
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\" /v "EnableICMPRedirect" /t REG_DWORD /d 0 /f

:: V-254351
:: Compatibility program inventory
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\AppCompat\" /v "DisableInventory" /t REG_DWORD /d 1 /f

:: V-254363
:: Heap termination on corruption
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer\" /v "NoHeapTerminationOnCorruption" /t REG_DWORD /d 0 /f

:: V-254481
:: Global system objects
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\" /v "ProtectionMode" /t REG_DWORD /d 1 /f
