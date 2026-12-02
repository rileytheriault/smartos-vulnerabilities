# Intro

I want to start off by thanking the researcher that discovered CVE-2023-38120, ther3d0ne. Without his research I wouldn't have been able to pull the firmware off my SmartRG SR905acv to audit, as I couldn't access the flash or UART headers without damaging the device which is the property of my ISP. You can read the write-up he wrote here: https://thered0ne.com/?p=152.

SmartOS is an OpenWrt based operating system and management platform used in Adtran's Service Delivery Gateway (SDG) product line, as well as their older SmartRG devices, such as my SR905acv. SmartOS uses many open source components, including the JUCI framework for the admin panel. JUCI is the cause of CVE-2026-132192, CVE-2026-132179 and CVE-2026-132184, and the other vulnerabilities were caused by proprietary SmartOS code. 

# Discovery of CVE-2026-132192 and CVE-2026-132152

My research started when I wanted to change some of my SmartRG SR905acv router's config, but when I looked through the admin panel, I couldn't find the config I wanted to change. Instead of giving up, I decided to see if the back-end endpoints that change that config were blocked for the ISP subscriber account, or if the pages for that config were just hidden in the front-end.

To do this, I replicated the JSON-RPC requests the front-end would send over websocket in Python, which included replicating the challenge-response sequence required to authenticate with the back-end. While looking through the front-end JavaScript that does the authentication, I noticed some dead SHA-1 hashing code.

![Screenshot of the front-end authentication code](writeup-assets/front-end-authentication-code.png)

As you can see, it actually entirely discards the SHA-1 contexts and uses the result from `self.$response()` instead, which computes the response like this:

```
salt = challenge_response["salt"]
server_challenge = challenge_response["token"]
client_challenge = <client-generated random 32 byte string>
response = MD5(client_challenge + server_challenge + md5crypt(password, salt))
```

The dead code is not a vulnerability, but it was extremely suspicious, because dead code left behind like this typically indicates a quick patch done by a developer who doesn't know the codebase well enough to know what can be removed without breaking anything.

After I replicated the authentication sequence and the UCI config change requests, I found that my assumptions were correct, the ISP subscriber account had the same privileges as the admin and support accounts. Next, I decided to do a Google search for vulnerabilities in SmartRG routers, and I found CVE-2023-38120, a command injection vulnerability in the ping utility of the SmartRG SR400ac. I decided to test it on my SR905acv, expecting it to be patched, but sure enough it worked.

![Screenshot of ping utility command injection in SmartOS 10.8.8.1](writeup-assets/ping-utility-command-injection.png)

This allowed me to add my SSH public key to the authorized_keys file in /FLASH/persist/etc/config/ssh, which then allowed me to use `scp` to copy the firmware off the device and onto my computer to further examine it. This allowed me to audit the back-end Lua plugins for JUCI's JSON-RPC over websocket backend, orangerpcd. After doing so, I discovered that the setpassword method from the /juci/system.user plugin was also vulnerable to OS command injection, and that the `juci.shell()` helper improperly escapes shell metacharacters using a regex denylist that misses ampersands, graves, `$()`, and newlines.

I reported this to Adtran's PSIRT on 20/07/2026, and the next morning Adtran's PSIRT responded and said they were investigating. While waiting for them to investigate, I looked through the shell scripts in `/usr/srg/scripts`, which is when I discovered the `check_pw_challenge.sh` script. This script computes the expected response to the login challenge as MD5(client_challenge + server_challenge + hash_from_etc_shadow), which meant it was new and not part of the old SHA-1 authentication.

This, combined with the dead SHA-1 hashing code from the front-end, was very suspicious to me, so I tried sending requests to the back-end with shell metacharacters in the username parameter, but that didn't work. I tried temporarily added a command to the `check_pw_challenge.sh` script to log when it was called, and found that it only logged something when proper login requests were sent.

I figured the back-end code that handles authentication might validate the username parameter before it runs the shell script (which it does), but might not validate the client_challenge parameter. Then I tried injecting a nc reverse shell command into the client_challenge parameter, not really expecting anything to happen. But it worked, the router connected to my reverse shell as root.

This is because SmartOS uses a modified version of orangerpcd which passes the client_response and client_challenge parameters from login requests directly to a `system()` call to run the `/usr/srg/scripts/check_pw_challenge.sh` script to check the received response against the expected response.

![SmartOS 10.8.8.1 Ghidra decompilation of orangerpcd](screenshots/CVE-2026-132152/smartos-10.8.8.1-ghidra-decompilation-and-poc.png)

This code uses the status code that the system() call returns to determine whether authentication was successful, so we can also inject `exit 0` to completely bypass the authentication.

![Login bypass PoC GIF](screenshots/CVE-2026-132152/login-bypass-poc.gif)

# Discovery of CVE-2026-132179

By this point, I read the README from the mkschreder/orangerpcd GitHub repository and discovered that I could send requests to the list method to list the JSON-RPC methods I could call. The README says the list method "Can only be executed after authenticating with the server." but this actually isn't true. The server doesn't bother checking the session ID it supposedly expects you to provide, nor does it check if you even provided one, it just returns a list of every method that is loaded from the Lua plugins at start-up.

When I was looking through this list, I noticed the write method from the /file object. I found the plugin that defines it, `/usr/lib/orange/api/file.lua`, then wrote a Python script to send request arguments that matched what it expected. Just as I suspected, I could write to any file on the device, which included being able to overwrite existing ones.

The commit to the mkschreder/orangerpcd repository that added the file.lua plugin is commit fbc41d2, which has the following commit message:

```
file: accept filename (will be checked for access permission by the server)
```

This however, is not true, as the server doesn't bother checking anything.

![RCE PoC screenshot](screenshots/CVE-2026-132179/rce-poc.png)

# Discovery of CVE-2026-132183 and CVE-2026-132184

I found these two vulnerabilities when looking through the CGI scripts from `/www/cgi-bin`. When I first opened `/www/cgi-bin/status` in my text editor, I wasn't entirely sure what information it provided, so I tested it by going to http://192.168.1.1/cgi-bin/status in my browser. When I did so, the router provided me with sensitive information without prior authentication. This includes:

Device identifiers:
- Serial number
- MAC address
- Device model (e.g. SR905AC061, SR900acv (GRX350) Main model)
- Hardware revision (e.g. C0)
- System type (e.g. GRX500 rev 1.2, lantiq/xrx500)
- Kernel version (e.g. 3.10.104)
- Firmware version and CDT (e.g. SMART/OS oxcart 10.8.8.1 (Oxio))

Connected device info:
- MAC addresses
- Hostnames
- Local IPs
- Last seen timestamps with precision to the second
- Sent/received bytes and packets

![Screenshot of cgi-bin/status opened in browser](screenshots/CVE-2026-132183/poc.png)

---

When I opened `/www/cgi-bin/juci-download` in my text editor, I immediately noticed that the regex it uses on the id field does not function as intended.

![Screenshot of /www/cgi-bin/juci-download](writeup-assets/cgi-bin-juci-download.png "Screenshot of /www/cgi-bin/juci-download")

The Lua regex used, `id:match("[%dabcdf]+")`, checks if id contains 1 or more characters from the following list:

1. %d - A numerical digit (0-9)
2. a
3. b
4. c
5. d
6. f

It does NOT check if the id parameter contains only characters from that list, it only has to contain one or more characters from the list to pass the check. It is also missing the letter "e".

So, for example, these id parameters will pass the check:
- ../et**c**/sh**a**dow
![Screenshot of md5crypt hashes in /etc/shadow](screenshots/CVE-2026-132184/read-etc-shadow-poc.png "Screenshot of md5crypt hashes in /etc/shadow")

- ../et**c**/**c**onfig/p**a**sswords
![Screenshot of md5crypt hashes in /etc/config/passwords](screenshots/CVE-2026-132184/read-passwords-config-poc.png "Screenshot of md5crypt hashes in /etc/config/passwords")

We can also access other paths, even if the absolute path doesn't contain any characters that match the list. For example:
- ../et**c**/../usr/lib/libz.so

# Adtran's inital response

On 27/07/2026, I received the following response from Adtran's PSIRT:


> Hi Riley,
>
> Thank you for providing the additional details and technical analysis regarding SmartOS.
>
> Following a thorough review with our product engineering team regarding your submissions, we would like to inform you that the SmartRG SR905acv running SmartOS v10.8.8.1 reached End-of-Life (EOL) status several years ago. Active software support and maintenance for this platform have been discontinued, and no further firmware updates or security patches will be released for this product line.
>
> We greatly appreciate your time, effort, and responsible disclosure in reporting these findings to our security team.
>
> Regards,
> Product.Security product.security@adtran.com

I was unhappy with this result, so later that day I reported what are now known as CVE-2026-132192, CVE-2026-132152, CVE-2026-132179, CVE-2026-132183 and CVE-2026-132184 to CERT/CC. On 28/07/2026 the status of the report was changed from pending to open. I worked on other projects while I waited for the report to progress.

On 18/09/2026, CERT/CC's vulnerability analysis team asked me for the email I used to contact Adtran's PSIRT, which I then provided. After this, I continued my research on SmartOS.

# Discovery of CVE-2026-132186

I discovered CVE-2026-132186 by auditing the C sources for orangerpcd from the mkschreder/orangerpcd GitHub repository. When auditing the libwebsockets server implementation from [orange_ws_server.c](https://github.com/mkschreder/orangerpcd/blob/master/src/orange_ws_server.c) I noticed that:

1. The size of the server's rx_queue and per-client tx_queue isn't tracked and limited.
2. There is no rate limiting.
3. The server is multi-threaded and processes requests even when the websocket thread is busy sending or receiving messages.

I then tested a very simple PoC script that repeatedly sends list method requests without waiting for responses. I chose the list method because, as previously mentioned, calling it does not require authentication, and the JSON payload it returns is 5194 bytes.

![orangerpcd DoS PoC GIF](screenshots/CVE-2026-132186/dos-poc.gif "orangerpcd DoS PoC GIF")

As you can see, this quickly makes orangerpcd consume all of the router's free memory, leading to a crash. This is because the websocket server thread is constantly processing LWS_CALLBACK_RECEIVE callbacks, adding to the server's TX queue, and the RPC thread is constantly processing the list method requests from the server's RX queue and creating new outgoing JSON-RPC messages with 5194 byte JSON payloads and adding them to the per-client TX queue. Since the size of the RX and TX queue's aren't tracked, they can grow without bounds and consume all of the router's free memory.

# Discovery of CVE-2026-132187

I discovered CVE-2026-132187 when I was looking through the `/www` directory and found `/www/quickstart.html`. I went to http://192.168.1.1/quickstart.html in my browser and started to look through the JavaScript sources to see what it did, but while doing so I noticed that my Wi-Fi network went down and I had no internet connection. At first I thought my router crashed, but I found that my WireGuard tunnel was still working on my phone, so Ethernet connections still worked, only the wireless interface was down. 

I had to restart my router to get my Wi-Fi working again, but once I did I went back to the quickstart.html page and monitored the Network tab to see what requests it was sending. When I did so I found that because it was failing to authenticate with orangerpcd using the quickstart user, it was repeatedly sending requests to http://192.168.1.1/cgi-bin/wifi-quickstart-complete. The `/www/cgi-bin/wiwi-quickstart-complete` script runs `/etc/init.d/quickstart stop`, which reloads the firewall, restarts orangerpcd, restarts dnsmasq, and runs `/usr/srg/scripts/network_restart.sh quickstart_stop`, which runs `wifi reload` and restarts dnsmasq again. It seems that the `wifi reload` command doesn't properly bring the wireless interface back up when called repeatedly.

The /www/cgi-bin/wifi-quickstart-complete endpoint will run `/etc/init.d/quickstart stop` regardless of whether quickstart is disabled or already completed.

![Wi-Fi Quickstart DoS PoC GIF](screenshots/CVE-2026-132187/wifi-quickstart-dos-poc.gif "Wi-Fi Quickstart DoS PoC GIF")

# Scope expansion to include other SmartRG devices

I decided to do a bit of OSINT, so I web-scraped the entireity of [adtran.com](https://adtran.com) and [investors.adtran.com](https://investors.adtran.com). This allowed me to do keyword searches on the entire site, which lead me to [this press release from October 23rd, 2019](https://investors.adtran.com/news/news-details/2019/SmartRG-First-to-Deliver-Open-CPE-Solutions/default.aspx), which says:

>  BERLIN--(BUSINESS WIRE)-- SmartRG, an ADTRAN company, (NASDAQ:ADTN), the leading provider of next-generation open networking and subscriber experience solutions, today unveiled SmartOS 11, a landmark achievement which realizes the principles and best practices established by the prplWrt project. Building on SmartOS’ silicon-agnostic heritage, SmartOS 11 will be immediately available on SmartRG devices on three different chipsets.
>
> prplWrt, hosted by the prpl Foundation, is focused on establishing an open-source, enterprise-grade software framework using OpenWrt™ to provide a common baseline of APIs for a high degree of customization and differentiation without sacrificing security or compatibility. The framework will power the next generation of Wi-Fi routers and gateways with secure, robust software and tools for testing, professional certification and continuous feature development.

I did some more digging and found the patch notes for SmartOS 10.8.8.1 on [community.adtran.com](https://community.adtran.com), dated January 2021, which also lists the SmartRG SR400ac and SmartRG SE80ac as supported devices. I wanted to know my SmartRG SR905acv was never updated to SmartOS 11 or later versions, so I looked at the patch notes for SmartOS 11.x, SmartOS 12.x, SmartOS 25.x and SmartOS 26.x too.

I found that SmartOS 11 does NOT support any SmartRG branded devices, and only supports the Adtran SDG product line. The latest SmartOS version for the SmartRG SR905acv, SR400ac, and SE80ac is SmartOS 10.8.12.1.

It the earliest SmartOS 11 version that I can find patch notes for is SmartOS 11.2.1.1.

SmartOS 11.2.1.1 supports the following devices:

- Adtran SDG 834-5 (FCC ID: HDC17600021F1, Approved: 01/08/2021)
- Adtran SDG 834-v6 (FCC ID: HDC-17600023F1, Approved: 31/01/2022)
- Adtran SDG 854-6 / 854-v6 (FCC ID: HDC-649A, Approved: 14/10/2021)

Based off this information, I'm guessing that plans changed, and development of SmartOS 11 for SmartRG devices was canceled so that Adtran could focus on developing their SDG product line.

# Discovery of CVE-2026-132188

I discovered CVE-2026-132188 when I noticed that my two SR905acv routers came with extremely similar default PSKs. I wanted to figure out why this was, so I looked for the script that generates the default PSK, and found it at `/usr/srg/scripts/generate-default-psk.sh`. I found that the default PSK is derived from the MAC address and the last character of MFG_MODEL (which is the last digit of the CDT ID, always numeric) + the 7 digit serial number, using a linear, non-cryptographic transformation. This means that if you know the MAC address (which can be obtained by capturing a BSSID frame), there are only 100 million (10^8) possible PSKs. If an attacker is within radio range and can capture a BSSID frame and a 4-way handshake (EAPOL frames), they can brute force the default PSK using offline cracking within seconds to minutes.

![Default PSK cracking PoC screenshot](screenshots/CVE-2026-132188/default-psk-cracking.png "Default PSK cracking PoC screenshot")

An attacker can also easily reduce the average number of PSKs that need to be tested. For example, by searching "SR400ac" on eBay and noting down visible serial numbers, you can see that:

1. The last character of MFG_MODEL, which is the last digit of the CDT ID, isn't random (I only see 0, 1, 7 and 8)
2. The first digit of the serial number is always 5 or 6
3. The remaining digits are an incremental counter, so 000000-999999 can be searched sequentially

This reduces the number of possible default PSK permutations for the SR400ac down to 2.5 x 10^7.

# Further research into CVE-2026-132192

I manually searched all 68 Lua plugins from SmartOS 10.8.8.1 for OS command injections, and found that in total, there are 32 exploitable methods from 15 different plugins (all tested and verified).

There are two different categories of OS command injection vulnerabilities in the backend Lua plugins from SmartOS 10.8.8.1. The first category, which is the most common, uses juci.shell(), which passes improperly sanitized parameters to io.popen(). The second category, which only applies to /juci/smartrg.voip, use _sys_cmd and _asterisk_cmd, which passes the unsanitized command directly to io.popen().

Exploitable:
1. /juci/smartrg.voip in block_addr, test_connection_start, test_connection_abort, and test_connection_status
2. /juci/smartrg.voiplogs in calltrace
3. /juci/wireless in txpowerlist, station and birth_certificate
4. /juci/smartrg.diagnostics in ping and traceroute
5. /juci/diagnostics in ping and traceroute
6. /juci/system.user in setpassword
7. /juci/smartrg.system.user in setpasswordhash
8. /juci/system.conf in backup and restore
9. /juci/smartrg.devices in device_command and group_command
10. /juci/intellifi_devices in remoteReboot, remoteReset, remoteCopy, remoteUpgrade, and remoteUpgradeCheck
11. /juci/system in log and loggrep
12. /juci/dashboard in translateDashboard and changeTheme
13. /juci/ui in set_wifi_key_reminder 
14. /juci/smartrg.sysupgrade in cancel
15. /uci in set, add, delete and commits

Not exploitable:
- /juci/smartrg.voip in asterisk_cmd (acl is missing execute permission)
- /juci/smartrg.voip in asterisk_json_cmd (script is broken, will throw error before shell)
- /juci/smartrg.voiplogs in get_log_channels (script is broken, just like asterisk_json_cmd in /juci/smartrg.voip)
- /juci/smartrg.diagnostics ping6 and traceroute6 (acl is missing execute permission)
- /juci/diagnostics in ping6 and traceroute6 (acl is missing execute permission)
- /juci/smartrg.system.user in setpassword (acl is missing execute permission)

# VINCE case VU#690630 opened

On 29/09/2026, VINCE Case VU#690630 was opened with Adtran's PSIRT. On 01/10/2026 I reported CVE-2026-132186, CVE-2026-132187, and CVE-2026-132188, and requested the scope of the case be expanded to include the SmartRG SR400ac and SE80ac in addition to the SR905acv.

# Scope expansion to include the Adtran SDG product line

On 02/10/2026, I noticed that the ZDI advisory for CVE-2023-38120 says that it was patched in SmartOS 12.1.3.1. However, as previously noted, I found that SmartOS 11.x and later versions only support the Adtran SDG product line, so I questioned Adtran about this. After reading the press release from earlier, I had assumed that SmartOS 11 was a total rewrite of SmartOS, but I was starting to doubt this.

On 05/10/2026, I discovered CVE-2024-31977, a vulnerability in the ping/traceroute utility from the admin panel, which is identical to CVE-2023-38120. The researcher that discovered CVE-2024-31977 uploaded this PoC GIF to their GitHub:

![CVE-2024-31977 PoC GIF](https://github.com/actuator/cve/blob/main/AdTran/Adtran-834-5-OS_CMD_INJ.gif?raw=true)

After finding this GIF, I immediatly realized that the Adtran SDG product line still uses the same JUCI/orangerpcd codebase. I presented this finding to Adtran in the CERT/CC case and requested that the scope of the case be updated to include the SDG product line.

# Discovery of CVE-2026-132189 and CVE-2026-132190

I found these two vulnerabilities when I tried SSHing into my router using the admin account (admin@192.168.1.1) and was brought to a clish interface with minimal commands. I found that I could press `?` to list the commands I could run, which is how I found the `tcl` command. The description shown for the `tcl` command is "Run a raw TCL command line", and by searching for this description I found the file that defines it, `/etc/clish/debug-commands.xml`. I examined the implementation file and found that the `tcl` command runs arbitrary commands as root.

![clish tcl run arbitrary commands PoC screenshot](screenshots/CVE-2026-132189/clish-tcl-debug-command-run-arbitrary-commands.png "clish tcl run arbitrary commands PoC screenshot")

This lead me to audit the other clish implementation files, which lead to me discovering that the `show config` command defined in `/etc/clish/enable-mode.xml`, is vulnerable to path traversal.

![clish show config path traversal PoC screenshot](screenshots/CVE-2026-132190/clish-show-config-path-traversal.png "clish show config path traversal PoC screenshot")

I reported these vulnerabilities on 07/10/2026.

# Adtran's response

On 09/10/2026, Adtran finished their investigation and reported the following:

- CVE-2026-132192, CVE-2026-132186 and CVE-2026-132187 exist in the latest SmartOS version (26.6.7.1).
- CVE-2026-132152 and CVE-2026-132183 were patched in SmartOS 10.8.12.1.
- CVE-2026-132189 and CVE-2026-132190 were patched in SmartOS 11.2.x.x.
- CVE-2026-132179 and CVE-2026-132184 were patched in SmartOS 12.6.1.1.

# Discovery of CVE-2026-132191 and failed patch attempt for CVE-2026-132152

I found CVE-2026-132191 by auditing the `/lib/upgrade/platform.sh` script, which contains a weak, hard-coded key that is used to encrypt/decrypt firmware images and CDTs.

![Weak, hardcoded firmware encryption key screenshot](screenshots/CVE-2026-132191/decoded.png)

Additionally, only a single round of MD5 is used for the key derivation function, making it extremely vulnerable to offline dictionary attacks.

I was able to test if this key is still used in newer SmartOS versions when I found that someone had uploaded SmartOS 25.6.5.1 on GitHub. Using the `binwalk` utility, I found that the .img is a POSIX tar archive. I extracted the tar archive with `7z`, which gave me a 100 MB smartos-25.6.5.1-mediatek-filogic-polecat-root.squashfs.nib file that is encrypted with OpenSSL.

The .nib file extension is not standard, and is actually just .bin spelled backwards.

Decrypting this .nib file provides a file which `binwalk` identifies as a SquashFS 4.0 filesystem with lzma compression. However, I found that no SquashFS extraction tool could extract it. This is because it's actually a MediaTek image that uses some weird multi-image format that standard tools are unable to extract.

![Decrypting SmartOS 25.6.5.1 screenshot](screenshots/CVE-2026-132191/pocs/smartos-25.6.5.1.png)

I found that I could partially extract this MediaTek image using `7z`, which gives me a 7.5 MB file with the Kernels and Device Tree Blobs. Then, I can take the exact size of this file (e.g. 7581835 bytes), extract everything after that offset to another file, then use `binwalk -Me` to extract that. This extracts everything from the rootfs, except everything is spread across 1,489 hex code offset folders in `decompressed.bin` chunks. However, this is not much of an issue, as I'm able to search for strings to find which `decompressed.bin` chunk the file I'm looking for is in, then extract it if multiple files are packed into a single chunk.

![Extracted files screenshot](writeup-assets/accessing-smartos-25.6.5.1.png)

This allowed me to audit the version of orangerpcd that's included with SmartOS 25.6.5.1 using Ghidra, which lead to me finding that CVE-2026-132152 wasn't actually patched. The only difference between the version from SmartOS 10.8.8.1 and the version from SmartOS 25.6.5.1 is single quotes were added around the username, client_challenge, and server_challenge parameters. This attempted patch can be bypassed by simply including a single quote before the shell metacharacters and command.

![Ghidra decompilation of orangerpcd from SmartOS 25.6.5.1](screenshots/CVE-2026-132152/smartos-25.6.5.1-ghidra-decompilation.png)

I modified my PoC script to work on all SmartOS versions, then reported these new findings to Adtran's PSIRT on 10/10/2026.

# Decrypting 26 different SmartOS versions

After I was able to decrypt SmartOS 25.6.5.1, I wanted to find some newer versions to decrypt and audit. By searching "SmartRG" on [archive.org](https://archive.org), I was able to find [this](https://archive.org/details/smartrg-firmware).

![archive.org firmware](writeup-assets/smartos-firmware-archive.png)

So apparently two Adtran customers, Inland Networks (on http://204.14.99.12) and Sisqtel (on http://bandwidth.sisqtel.net/speedtest/), have been accidentally leaking every SmartOS release for years.

![Sisqtel firmware leak screenshot](writeup-assets/sisqtel-firmware-leak.png)

This allowed me to [download, decrypt, and audit 26 different SmartOS versions](screenshots/CVE-2026-132191).

# Further research into CVE-2026-132192

After decrypting the latest SmartOS version (26.6.7.1 at the time), I wanted to get the Lua plugins for orangerpcd running on my SmartRG SR905acv. There was just one small problem with this, SmartOS 26.6.7.1 uses the same MediaTek multi-image format, so the plugins were packed into `decompressed.bin` chunks and spread across hex code offset folders.

So I quickly wrote a Python script to gather and separate these `decompressed.bin` chunks by:

1. ELF headers
2. Lua shebangs (#!/usr/bin/lua)
3. Shell/bash shebangs (#!/bin/sh and #!/bin/bash)

Then I spent a few hours manually reassembling the 79 Lua scripts from the `/usr/lib/orange` folder, using SmartOS 10.8.8.1 as a reference. Some Lua scripts didn't have shebangs and had to be manually separated, and some Lua scripts I didn't recognize from SmartOS 10.8.8.1. I used the ACLs (found in `/usr/lib/orange/acl`), to figure out the names of the scripts I couldn't find in SmartOS 10.8.8.1.

Next, I audited the plugins and found 36 methods in 17 different plugins that contain OS command injection vulnerabilities.

Then I ziped all the scripts I extracted and uploaded them to my SR905acv. I had to slightly modify a couple scripts to get them to load without errors, but after that, they all loaded properly. The SmartOS 10.8.8.1 WebUI doesn't load properly with these scripts, but this doesn't matter for testing purposes.

Next, I tested all 36 methods and found that 31 methods in 16 plugins are exploitable. I provided the full list to Adtran's PSIRT on 14/10/2026.

Exploitable:
1. /juci/diagnostics in ping and traceroute
2. /juci/dashboard in translateDashboard or changeTheme
3. /juci/intellifi_devices in getSatelliteChannels, remoteReboot, remoteReset, removeSatellite, addSatellite and pairSatellite
4. /juci/smartrg.devices in device_command, group_command and delete_device
5. /juci/smartrg.system in releaseversion
6. /juci/smartrg.events in lookUpMac
7. /juci/wireless in txpowerlist, station, htm, freqlist and birth_certificate
8. /juci/minidlna in autocomplete
9. /juci/system.logs in log
10. /juci/system in log and loggrep
11. /juci/system.conf in backup and restore
12. /juci/system.user in setpassword
13. /juci/smartrg.sysupgrade in cancel
14. /juci/smartrg.system.user in setpasswordhash
15. /juci/smartrg.quickstart in set_password
16. /juci/ui in set_wifi_key_reminder

Not exploitable:
- /juci/diagnostics in ping6 and traceroute6 (missing from acls)
- /juci/smartrg.system.user in setpassword (missing from acls)
- /juci/smartrg.quickstart in make_qr (missing from acls)
- /support in contact (missing from acls)

You can find screenshots of this testing [here](screenshots/CVE-2026-132192).

# Adtran's response

On 15/10/2026, Adtran reported the following:

- CVE-2026-132152 existed in the latest SmartOS version (26.6.7.1).
- They verified my findings regarding CVE-2026-132192.
- They were still investigating CVE-2026-132191.

# Accidental leak of information regarding CVE-2026-132152 and CVE-2026-132192

On 22/10/2026, I informed Adtran's PSIRT that they seemed to have accidentally included the following information regarding CVE-2026-132152 and CVE-2026-132192 in the publicly available SmartOS 26.6.10.1 patch notes:

```
Hardened the login check, the network diagnostic tools and the request handling
of the web management interface. These functions no longer pass values from a
request to a system shell.
```

![Screenshot of SmartOS 26.6.10.1 patch notes](writeup-assets/leak-of-vulnerability-information.png)

The same day, Adtran apologized for this, removed the SmartOS 26.6.10.1 patch notes, and gave the following update:

- CVE-2026-132191 exists in the latest SmartOS version (26.6.10.1).
- Another researcher reported an instance of CVE-2026-132192 to them.

The information that was leaked is only partially accurate, as the patch for CVE-2026-132192 in SmartOS 26.6.10.1 was adding newlines to the regex denylist in `juci.shell()`.

![Patch for CVE-2026-132192 in SmartOS 26.6.10.1](writeup-assets/26.6.10.1-shell-injection-patch.png)

I informed Adtran's PSIRT that the patch that was released was expanding the regex denylist for the third time. I proposed a better solution, adding a proper Lua C functionality interface to orangerpcd. This way, Lua plugins can call linked C functions instead of running shell commands. I also informed them that the author of JUCI, Martin Schröder, abandoned the project several years ago. After this, Adtrans PSIRT informed me that JUCI and orangerpcd will be removed entirely in the next SmartOS release.

I also decided to rewrite orangerpcd to implement a proper Lua C functionality interface and improve the security of it as a personal project. I'm still actively developing and improving it, but it will be available on my GitHub [here](https://github.com/rileytheriault/neo-orangerpcd).

# VINCE case VU#368168 opened

On 09/11/2026, VINCE case VU#368168 was opened, and the other independent researcher, Tony Spark (aka. daumega), was added to it. They reported an OS command injection in the /juci/diagnostics plugin from SmartOS 25.6.5.1 on their Adtran 854-v6 to Adtran's PSIRT on 03/10/2026.

# Conclusion

I think that Adtran's PSIRT did a very good job handling this vulnerability disclosure. They were able to confirm all of the vulnerabilities I reported, and provided me with the exact versions in which vulnerabilities were patched in.
