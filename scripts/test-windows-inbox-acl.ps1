<#
.SYNOPSIS
Checks synthetic share and NTFS descriptors in memory with Windows Authz.
.DESCRIPTION
Run from PowerShell on Windows. There are no accounts, group lookups, shares,
files, permission edits or network connections associated with the descriptors.
The share grants its worker Change. The NTFS directory grants that worker add
file and traverse on that directory only. Its inheritable entries give each
upload the receiver's full control and an OWNER RIGHTS entry, so the uploading
worker owns the file but cannot reopen it to read, replace, rename, delete or
change its ACL. Without inheritable entries, NTFS gives an upload the
uploader's default descriptor: the worker keeps full control and the receiver
cannot read it without elevation. Received files and the generation directory
are separate, receiver-owned protected descriptors. An upload with an
outstanding writer handle is still untrusted. Promote a separately validated,
receiver-created copy to the vault. Live SMB negotiation, token groups,
privileges, and the authentication of a remote client require deployment tests.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Windows is required.' }
$fixture = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../examples/windows-inbox-acl.json') |
    ConvertFrom-Json -AsHashtable

if (-not ('NoahAclFixture.Authz' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace NoahAclFixture {
    public static class Authz {
        [StructLayout(LayoutKind.Sequential)]
        private struct Request {
            public uint DesiredAccess;
            public IntPtr PrincipalSelfSid, ObjectTypeList;
            public uint ObjectTypeListLength;
            public IntPtr OptionalArguments;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Reply {
            public uint ResultListLength;
            public IntPtr GrantedAccessMask, SaclEvaluationResults, Error;
        }
        [DllImport("authz.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        private static extern bool AuthzInitializeResourceManager(uint flags, IntPtr access,
            IntPtr groups, IntPtr freeGroups, string name, out IntPtr manager);
        [DllImport("authz.dll", SetLastError=true)]
        private static extern bool AuthzInitializeContextFromSid(uint flags, byte[] sid,
            IntPtr manager, IntPtr expiration, long identifier, IntPtr args, out IntPtr context);
        [DllImport("authz.dll", SetLastError=true)]
        private static extern bool AuthzAccessCheck(uint flags, IntPtr context, ref Request request,
            IntPtr audit, byte[] descriptor, IntPtr others, uint count, ref Reply reply, IntPtr cache);
        [DllImport("authz.dll")] private static extern bool AuthzFreeContext(IntPtr context);
        [DllImport("authz.dll")] private static extern bool AuthzFreeResourceManager(IntPtr manager);

        public static bool Allows(byte[] sid, byte[] descriptor, uint mask) {
            IntPtr manager = IntPtr.Zero, context = IntPtr.Zero, result = IntPtr.Zero;
            try {
                // NO_AUDIT and SKIP_TOKEN_GROUPS keep the check local and self-contained.
                if (!AuthzInitializeResourceManager(1, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                                                    "Noah fixture", out manager))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!AuthzInitializeContextFromSid(2, sid, manager, IntPtr.Zero, 0,
                                                   IntPtr.Zero, out context))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                result = Marshal.AllocHGlobal(8);
                var reply = new Reply { ResultListLength = 1, GrantedAccessMask = result,
                                        Error = IntPtr.Add(result, 4) };
                var request = new Request { DesiredAccess = mask };
                if (!AuthzAccessCheck(0, context, ref request, IntPtr.Zero, descriptor,
                                      IntPtr.Zero, 0, ref reply, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                int error = Marshal.ReadInt32(reply.Error);
                if (error == 5) return false;
                if (error != 0) throw new Win32Exception(error);
                return (unchecked((uint)Marshal.ReadInt32(result)) & mask) == mask;
            } finally {
                if (result != IntPtr.Zero) Marshal.FreeHGlobal(result);
                if (context != IntPtr.Zero) AuthzFreeContext(context);
                if (manager != IntPtr.Zero) AuthzFreeResourceManager(manager);
            }
        }
    }
}
'@
}

function Get-Descriptor([string]$Name, [string]$Worker) {
    $sddl = $fixture.descriptors[$Name].Replace('{worker}', $fixture.principals[$Worker]).
        Replace('{receiver}', $fixture.principals.receiver)
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $bytes = [byte[]]::new($sd.BinaryLength)
    $sd.GetBinaryForm($bytes, 0)
    return ,$bytes
}

function Test-Right([string]$Actor, [byte[]]$Descriptor, [uint32]$Mask) {
    $sid = [System.Security.Principal.SecurityIdentifier]::new($fixture.principals[$Actor])
    $bytes = [byte[]]::new($sid.BinaryLength)
    $sid.GetBinaryForm($bytes, 0)
    [NoahAclFixture.Authz]::Allows($bytes, $Descriptor, $Mask)
}

$checks = [Collections.Generic.List[string]]::new()
function Assert-Decision([string]$Case, [bool]$Allowed, [bool]$Expected) {
    if ($Allowed -ne $Expected) { throw "$Case returned $Allowed, expected $Expected" }
    $checks.Add($Case)
}

$workers = @('worker_a', 'worker_b')
$deniedOnInbox = @{
    list = 1; addDirectory = 4; deleteChild = 64; delete = 0x10000
    changeAcl = 0x40000; takeOwnership = 0x80000
}
$protectedRights = @{
    read = 1; write = 2; append = 4; delete = 0x10000
    changeAcl = 0x40000; takeOwnership = 0x80000
}
foreach ($target in $workers) {
    $share = Get-Descriptor worker_share $target
    $directory = Get-Descriptor worker_directory $target
    foreach ($actor in $workers) {
        $own = $actor -eq $target
        foreach ($mask in 2, 0x20) {
            $shareAllowed = Test-Right $actor $share $mask
            $ntfsAllowed = Test-Right $actor $directory $mask
            Assert-Decision "$actor $target share $mask" $shareAllowed $own
            Assert-Decision "$actor $target NTFS $mask" $ntfsAllowed $own
            Assert-Decision "$actor $target combined $mask" ($shareAllowed -and $ntfsAllowed) $own
        }
        foreach ($right in $deniedOnInbox.GetEnumerator()) {
            Assert-Decision "$actor $target NTFS $($right.Key)" (Test-Right $actor $directory $right.Value) $false
        }
        foreach ($mask in 0x40000, 0x80000) {
            Assert-Decision "$actor $target share management $mask" (Test-Right $actor $share $mask) $false
        }
    }
    foreach ($sd in @($share, $directory)) {
        Assert-Decision "receiver administers $target" (Test-Right receiver $sd 0x1f01ff) $true
    }
}
function Get-AceKeys([System.Security.AccessControl.RawSecurityDescriptor]$Descriptor, [switch]$FileInheritance) {
    $inherit = [System.Security.AccessControl.AceFlags]::ObjectInherit
    $inherited = [System.Security.AccessControl.AceFlags]::Inherited
    @($Descriptor.DiscretionaryAcl | ForEach-Object {
        if ($_.AceType -ne 'AccessAllowed') { throw 'Only allow ACEs are expected.' }
        if ($FileInheritance -and -not ($_.AceFlags -band $inherit)) { return }
        if (-not $FileInheritance -and $_.AceFlags -ne $inherited) { throw 'Upload ACEs must all be inherited.' }
        "$($_.SecurityIdentifier),$($_.AccessMask)"
    }) | Sort-Object
}
$uploadRights = $protectedRights + @{ readControl = 0x20000 }
foreach ($target in $workers) {
    $directory = [System.Security.AccessControl.RawSecurityDescriptor]::new((Get-Descriptor worker_directory $target), 0)
    $uploadBytes = Get-Descriptor worker_upload $target
    $upload = [System.Security.AccessControl.RawSecurityDescriptor]::new($uploadBytes, 0)
    # The upload descriptor is what NTFS derives for a new file from the directory's inheritable entries.
    $derived = ((Get-AceKeys $directory -FileInheritance) -join ';') -eq ((Get-AceKeys $upload) -join ';')
    Assert-Decision "$target upload inherits the directory entries" $derived $true
    Assert-Decision "$target upload owned by its worker" ($upload.Owner.Value -eq $fixture.principals[$target]) $true
    foreach ($right in $uploadRights.GetEnumerator()) {
        foreach ($actor in $workers) {
            Assert-Decision "$actor $target upload $($right.Key)" (Test-Right $actor $uploadBytes $right.Value) $false
        }
        Assert-Decision "receiver $target upload $($right.Key)" (Test-Right receiver $uploadBytes $right.Value) $true
    }
}
foreach ($resource in 'receiver_file', 'vault_directory') {
    $sd = Get-Descriptor $resource worker_a
    foreach ($right in $protectedRights.GetEnumerator()) {
        foreach ($actor in $workers) {
            Assert-Decision "$actor $resource $($right.Key)" (Test-Right $actor $sd $right.Value) $false
        }
        Assert-Decision "receiver $resource $($right.Key)" (Test-Right receiver $sd $right.Value) $true
    }
}
"$($checks.Count) Windows Authz fixture decisions passed."
