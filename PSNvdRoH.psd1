# Module manifest for the PSNvdRoH PowerShell module.
# The manifest is used by PowerShell to load the module and expose the cmdlet.
@{
    RootModule = 'PSNvdRoH.psm1'
    ModuleVersion = '0.1.0'
    GUID = 'd69d6d3a-2b6d-4d4b-8d9b-5a8f7c7a9e12'
    Author = 'IT-Administrators'
    Copyright = '(c) 2026 PSNvdRoH'
    Description = 'Cross-platform PowerShell module to query the National Vulnerability Database.'
    PowerShellVersion = '7.4'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @('Get-NvdCve', 'Get-NvdCveHistory')
    FileList = @('PSNvdRoH.psm1', 'dist/NvdClient.dll')    
    PrivateData = @{
        PSData = @{
            ProjectUri = 'https://github.com/IT-Administrators/PSNvdRoH'
            LicenseUri = 'https://github.com/IT-Administrators/PSNvdRoH/blob/main/LICENSE'
            ReleaseNotes = 'Initial version'
            Tags = @('Nvd','Database','PowerShell','Cross-platform', 'Vulnerability')
        }
    }
}
