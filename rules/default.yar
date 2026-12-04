// default.yar - built-in YARA rules, applied to every memory dump, decrypted buffer, script and
// dropped file of every run (the built-in engine supports the common subset - see controller/yara.cpp).
// Add your own *.yar files next to this one, or pass --yara <file>.

rule Mimikatz_Strings
{
    meta:
        description = "Mimikatz credential dumper"
        attack = "T1003.001"
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "gentilkiwi" ascii wide nocase
        $c = "mimikatz" ascii wide nocase
        $d = "lsadump::" ascii wide nocase
    condition:
        2 of them
}

rule CobaltStrike_Beacon_Strings
{
    meta:
        description = "Cobalt Strike beacon"
        attack = "T1071.001"
    strings:
        $a = "%s as %s\\%s: %d" ascii
        $b = "beacon.dll" ascii
        $c = "ReflectiveLoader" ascii
        $d = "%02d/%02d/%02d %02d:%02d:%02d" ascii
        $e = "could not spawn %s: %d" ascii
    condition:
        2 of them
}

rule Metasploit_Shellcode_Prologue
{
    meta:
        description = "Metasploit / msfvenom shellcode block API prologue"
        attack = "T1620"
    strings:
        $x86 = { FC E8 8? 00 00 00 60 89 E5 31 }
        $x64 = { FC 48 83 E4 F0 E8 C? 00 00 00 41 51 41 50 52 }
    condition:
        any of them
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute cradle"
        attack = "T1059.001"
    strings:
        $a = "DownloadString(" ascii wide nocase
        $b = "IEX" ascii wide nocase
        $c = "Invoke-Expression" ascii wide nocase
        $d = "Net.WebClient" ascii wide nocase
        $e = "DownloadData(" ascii wide nocase
    condition:
        ($a or $e) and ($b or $c or $d)
}

rule Ransom_Note_Text
{
    meta:
        description = "ransom note wording"
        attack = "T1486"
    strings:
        $a = "your files have been encrypted" ascii wide nocase
        $b = "decrypt your files" ascii wide nocase
        $c = "bitcoin" ascii wide nocase
        $d = "private key" ascii wide nocase
    condition:
        ($a or $b) and ($c or $d)
}

rule UPX_Packed
{
    meta:
        description = "UPX packed executable"
        attack = "T1027.002"
    strings:
        $a = "UPX0" ascii
        $b = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and $a and $b
}

rule WinBox_Test_Sample
{
    meta:
        description = "the WinBox behaviour sample (self-test)"
    strings:
        $ua = "WinBoxSample/1.0" ascii wide
        $c2 = "winbox-test.invalid" ascii wide
    condition:
        all of them
}
