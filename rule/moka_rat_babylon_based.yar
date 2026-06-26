rule Moka_RAT_BabylonBased
{
    meta:
        description   = "Detects Moka RAT based on Babylon RAT framework"
        author        = "Ayush-Pathania"
        date          = "2026-06-24"
        sha256        = "2F8B6FF170D5C231FC25D0ECC9B907448A5CDEA6513BEF52A10856FD1B814479"
        reference     = "MalwareBazaar"
        severity      = "high"

strings:
        // Unique mutex identifier
        $mutex        = "2e591605-f3c6-4f28-ac1c-4c6708598eea" ascii wide
        // C2 domain
        $c2_domain    = "fb88.gay" ascii wide nocase
        // Developer PDB artifact
        $pdb          = "sqliteProject.pdb" ascii
        // Babylon RAT identification string
        $rat_string   = "Babylon RAT Client" ascii wide
        // Persistence registry value name
        $reg_value    = "Moka" wide
        // Exfiltration staging directory name
        $config_dir   = "ConfigsEx" wide ascii
        // Accompanying C2 Infrastructure IPs
        $c2_ip1 = "104.21.47.35" ascii wide
        $c2_ip2 = "172.67.170.89" ascii wide
    condition:
        uint16(0) == 0x5A4D                         // MZ header (PE file)
        and (
           $mutex or
            $c2_domain or
            $pdb or
            any of ($c2_ip*) or                     // Triggers if either IP is found
            ($rat_string and $config_dir) or
            ($reg_value and $config_dir)
        )
}