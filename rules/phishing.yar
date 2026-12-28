/*
  Phishing content rules. Scan DECODED email bodies and attachments,
  not raw .eml files, because attachments are usually base64 encoded.
*/

rule HTML_Smuggling_Blob_Download
{
    meta:
        description = "HTML that decodes data in the browser and saves it as a file"
        attack = "T1027.006"
    strings:
        $html = /<(html|script)[\s>]/ nocase
        $decode1 = "atob(" nocase
        $decode2 = "Uint8Array" nocase
        $blob = "new Blob(" nocase
        $url = "createObjectURL" nocase
        $save = ".download" nocase
    condition:
        filesize < 5MB and $html and any of ($decode*) and $blob and $url and $save
}

rule HTML_Password_Form_External_Post
{
    meta:
        description = "HTML with a password field that submits to a full external URL"
        attack = "T1598.002"
    strings:
        $form = /<form[^>]{0,300}action\s{0,5}=\s{0,5}["']?https?:\/\// nocase
        $password = /<input[^>]{0,300}type\s{0,5}=\s{0,5}["']?password/ nocase
    condition:
        filesize < 5MB and $form and $password
}

rule SVG_Script_Redirect
{
    meta:
        description = "SVG image containing script that redirects or decodes data"
        attack = "T1027.017"
    strings:
        $svg = /<svg[\s>]/ nocase
        $script = /<script[\s>]/ nocase
        $action1 = "window.location" nocase
        $action2 = "location.href" nocase
        $action3 = "atob(" nocase
    condition:
        filesize < 2MB and $svg in (0..1024) and $script and any of ($action*)
}

rule Device_Code_Phishing_Lure
{
    meta:
        description = "Real Microsoft device login link plus code instructions and lure wording"
        attack = "T1528, T1566.002"
    strings:
        $link1 = "microsoft.com/devicelogin" nocase
        $link2 = "aka.ms/devicelogin" nocase
        $code = /(enter|use|copy|paste)[^.<]{0,40}code/ nocase
        $lure1 = "shared a document" nocase
        $lure2 = "secure document" nocase
        $lure3 = "voicemail" nocase
        $lure4 = "invoice" nocase
        $lure5 = "expires in" nocase
    condition:
        filesize < 1MB and any of ($link*) and $code and any of ($lure*)
}
