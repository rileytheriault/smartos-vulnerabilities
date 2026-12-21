# Overview

Multiple security vulnerabilities have been discovered in Adtran routers running SmartOS. SmartOS is an OpenWrt based operating system and management platform used in Adtran's Service Delivery Gateway (SDG) product line, as well as their older SmartRG devices.

# Descriptions

## CVE-2026-132192

In SmartOS 26.6.7.1 and prior versions, multiple JSON-RPC methods for the admin panel that take user-supplied parameters are vulnerable to OS command injection, allowing attackers with access to the admin, support or ISP subscriber accounts to run arbitrary commands as root. The root cause of this vulnerability is user-supplied parameters being passed to the `juci.shell()` helper function, which relies on a regex denylist to escape shell metacharacters.

Previous advisories (CVE-2023-38120 and CVE-2024-31977) attempted to address isolated instances of this vulnerability with iterative, incomplete patches for the regex in `juci.shell()`. Further auditing reveals 31 methods within 16 Lua plugins are exploitable in SmartOS 26.6.7.1.

CVSS 3.1 Score: 8.8

CVSS 3.1 Metrics: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## CVE-2026-132152

In SmartOS 26.6.7.1 and prior versions, the login JSON-RPC method is vulnerable to OS command injection, allowing unauthenticated attackers to run arbitrary commands as root. The cause of this vulnerability is unsanitized user-supplied parameters being passed to a `system()` call by the JSON-RPC over websocket server, orangerpcd, to run a shell script to check the login challenge response against the expected response.

CVSS 3.1 Score: 9.8

CVSS 3.1 Metrics: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## CVE-2026-132179

In SmartOS 12.5.5.1 and prior versions, the write method from the /file JSON-RPC endpoint allows attackers with access to the admin, support or ISP subscriber accounts to arbitrarily write to files on the device allowing for remote code execution.

CVSS 3.1 Score: 8.8

CVSS 3.1 Metrics: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## CVE-2026-132183

In SmartOS 10.8.8.1 and prior versions, the /cgi-bin/status endpoint allows unauthenticated attackers to view sensitive device hardware identifiers, as well as connected device activity timestamps and sent/received bytes and packets.

CVSS 3.1 Score: 5.3

CVSS 3.1 Metrics: AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N

## CVE-2026-132184

In SmartOS 12.5.5.1 and prior versions, the /cgi-bin/juci-download endpoint allows unauthenticated attackers to arbitrarily read files on the device.

CVSS 3.1 Score: 7.5

CVSS 3.1 Metrics: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

## CVE-2026-132186

In SmartOS 26.6.10.1 and prior versions, an unauthenticated attacker can rapidly call the list JSON-RPC method without reading responses, causing a DoS via memory exhaustion by orangerpcd. The cause of this vulnerabilitity is the JSON-RPC over websocket server, orangerpcd, not tracking and limiting the size of the server's RX queue and client's TX queue, allowing them to grow without bounds when requests are sent faster than the server can process them.

CVSS 3.1 Score: 7.5

CVSS 3.1 Metrics: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H

## CVE-2026-132187

In SmartOS 26.6.10.1 and prior versions, an unauthenticated attacker can poll the /cgi-bin/wifi-quickstart-complete endpoint multiple times in rapid succession, which brings down the wireless interface until a manual reboot is performed.

CVSS 3.1 Score: 7.5

CVSS 3.1 Score: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H

## CVE-2026-132188

In SmartOS 10.8.12.1 and prior versions, the default WPA2/WPA3 Pre-Shared-Key (PSK) is derived using a non-cryptographic, linear transformation of the MAC address and last 8 digits of the serial number. An attacker can obtain the MAC address from a BSSID frame, capture a 4-way handshake, and brute-force the default PSK using offline cracking within seconds to minutes.

CVSS 3.1 Score: 8.8

CVSS 3.1 Metrics: AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

## CVE-2026-132189

In SmartOS 10.8.12.1 and prior versions, an attacker on an adjacent network can SSH into a clish interface using the admin, support or ISP subscriber accounts where the `tcl` command runs arbitrary commands as root.

CVSS 3.1 Score: 7.8

CVSS 3.1 Metrics: AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## CVE-2026-132190

In SmartOS 10.8.12.1 and prior versions, an attacker on adjacent network can SSH into a clish interface using the admin, support or ISP subscriber accounts where the `show config` command is vulnerable to path traversal and allows them to arbitrarily read files on the device.

CVSS 3.1 Score: 5.5

CVSS 3.1 Metrics: AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## CVE-2026-132191

In SmartOS 26.6.10.1 and prior versions, a weak, hard-coded key is used to encrypt/decrypt firmware images and CDTs. Additionally, only a single round of MD5 is used for the key derivation function, making it extremely vulnerable to offline dictionary attacks.

CVSS 3.1 Score: 7.5

CVSS 3.1 Metrics: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

# Affected Devices

## SmartOS 26.6.7.1 Vulnerabilities

The vulnerabilities found in SmartOS 26.6.7.1, which includes CVE-2026-132152, CVE-2026-132186, CVE-2026-132187, CVE-2026-132191 and CVE-2026-132192 affect both the Adtran SDG and SmartRG SRG product lines.

### SmartRG SRG Series

- SmartRG SR400ac
- SmartRG SR905ac / SR905acv
- SmartRG SE80ac

### Adtran SDG 800 Series

- SDG 834-5 / 834-v6
- SDG 841-t6
- SDG 854-6 / 854-v6

### Adtran SDG 8600 Series

- SDG 8610
- SDG 8612
- SDG 8614
- SDG 8622
- SDG 8632

### Adtran SDG 8700 Series

- SDG 8712 / 8712v
- SDG 8713 / 8713v
- SDG 8732 / 8732v
- SDG 8733 / 8733a / 8733v
- SDG 8734 / 8734v

### Adtran SDG 9700 Series

- SDG 9712o
- SDG 9732i

## SmartOS 12.5.5.1 Vulnerabilities

The vulnerabilities found in SmartOS 12.5.5.1, which includes CVE-2026-132179 and CVE-2026-132184 affect both the Adtran SDG and SmartRG SRG product lines.

### SmartRG SRG Series

- SmartRG SR400ac
- SmartRG SR905ac / SR905acv
- SmartRG SE80ac

### Adtran SDG 800 Series

- SDG 834-5 / 834-v6
- SDG 841-t6
- SDG 854-6 / 854-v6

### Adtran SDG 8600 Series

- SDG 8610
- SDG 8612
- SDG 8614
- SDG 8622
- SDG 8632

## SmartOS 10.8.x.x Vulnerabilities

The vulnerabilities found in SmartOS 10.8.8.1, which includes CVE-2026-132183, and SmartOS 10.8.12.1, which includes CVE-2026-132188, CVE-2026-132189 and CVE-2026-132190 affect the SmartRG SRG product line.

### SmartRG SRG Series

- SmartRG SR400ac
- SmartRG SR905ac / SR905acv
- SmartRG SE80ac

# Recommended Mitigation

## Adtran SDG Series

All vulnerabilities found are patched in the latest SmartOS version, 26.11.4.1. Adtran customers are recommended to update their devices to SmartOS 26.11.4.1 immediately if they have not already done so.

### Upgrade Instructions

1. Log into the Adtran support portal and download the firmware image for the latest SmartOS version.
2. Connect your computer to the device.
3. Open a browser, and go to http://192.168.1.1/#!/login
4. Login with your device credentials.
5. Go to Admin > Update, click Browse, and select the firmware image.
6. Click Update Software. The device will reboot automatically when complete.

## SmartRG SRG Series

There is no official patch available for SmartRG devices, as Adtran discontinued support for these devices in SmartOS 11. The latest SmartOS version available for these devices is 10.8.12.1, which is affected by all the discovered vulnerabilities with the exception of CVE-2026-132183.

CVE-2026-132188 can be fixed by changing the Wi-Fi password from the default using the admin panel if you haven't already.

### Wi-Fi Password Change Instructions

1. Connect your computer to the device.
2. Open a browser, and go to http://192.168.1.1/#!/login
3. Login with your device credentials.
4. Go to Wifi > Networks, and change the default password to a secure password.
5. Click Apply to apply the configuration change.

### Unofficial Patch for Affected SmartRG Devices

If you have root SSH access on your SmartRG device, you can patch the vulnerabilities by running a few commands to create empty files in the overlay folder on the device's flash storage which overwrite the affected components every time the device boots.

**WARNING: This will entirely disable admin panel functionality, and clish interface functionality.**

1. Patch CVE-2026-132152, CVE-2026-132192, CVE-2026-132179 and CVE-2026-132186 (disables the admin panel)

```
mkdir /FLASH/overlay/usr
mkdir /FLASH/overlay/usr/bin
mkdir /FLASH/overlay/usr/lib
touch /FLASH/overlay/usr/bin/orangerpcd
touch /FLASH/overlay/usr/lib/liborange.so.0.0.0
```

2. Patch CVE-2026-132183, CVE-2026-132184 and CVE-2026-132187 

```
mkdir /FLASH/overlay/www
mkdir /FLASH/overlay/www/cgi-bin
touch /FLASH/overlay/www/cgi-bin/status
touch /FLASH/overlay/www/cgi-bin/juci-download
touch /FLASH/overlay/www/cgi-bin/wifi-quickstart
```

3. Patch CVE-2026-132189 and CVE-2026-132190 (disables clish interface functionality)

```
mkdir /FLASH/overlay/etc
mkdir /FLASH/overlay/etc/clish
touch /FLASH/overlay/etc/clish/enable-mode.xml
touch /FLASH/overlay/etc/clish/debug-commands.xml
```

4. Reboot the device

```
reboot
```


To undo these changes, you can delete the folders and empty files with these commands.

```
rm -rf /FLASH/overlay/usr
rm -rf /FLASH/overlay/www
rm -rf /FLASH/overlay/etc
```

# Timeline

### August 20th, 2026
- 23:14 - I reported CVE-2026-132192 to Adtran's PSIRT.

### August 21st, 2026
- 06:08 - Adtran's PSIRT acknowledged receipt of my report.
- 15:32 - I provided additional information regarding CVE-2026-132192.
- 20:59 - I reported CVE-2026-132152.

### August 22nd, 2026
- 15:24 - I provided further information regarding CVE-2026-132192.
- 17:21 - I provided additional information regarding CVE-2026-132152.

### August 24th, 2026
- 18:58 - I reported CVE-2026-132179.

### August 25th, 2026
- 06:51 - Adtran's PSIRT acknowledged receipt of my new reports.

### August 26th, 2026
- 13:11 - I reported CVE-2026-132183 and CVE-2026-132184.

### August 27th, 2026
- 05:48 - Adtran's PSIRT responded and said "the SmartRG SR905acv running SmartOS v10.8.8.1 reached End-of-Life (EOL) status several years ago. Active software support and maintenance for this platform have been discontinued, and no further firmware updates or security patches will be released for this product line.".
- 19:55 - I reported CVE-2026-132192, CVE-2026-132152, CVE-2026-132179, CVE-2026-132183 and CVE-2026-132184 to CERT/CC.

### August 28th, 2026
- CERT/CC report status changed from pending to open.

### Septemebr 29th, 2026
- CERT/CC case VU#690630 opened.

### October 1st, 2026
- I expanded the scope of my report to include the SR400ac and SE80ac.
- I reported CVE-2026-132186, CVE-2026-132187 and CVE-2026-132188.

### October 3rd, 2026
- Another researcher, Tony Spark (aka daumega), independently reported an instance of CVE-2026-132192 to Adtran's PSIRT.

### October 5th, 2026
- I expanded the scope of my report to include ths Adtran SDG product line.

### October 7th, 2026
- I reported CVE-2026-132189 and CVE-2026-132190.

### October 9th, 2026
- Adtran's PSIRT confirmed the existance of CVE-2026-132192, CVE-2026-132186 and CVE-2026-132187 in the latest SmartOS version (26.6.7.1).
- Adtran's PSIRT reported that CVE-2026-132152 and CVE-2026-132183 are patched in SmartOS 10.8.12.1.
- Adtran's PSIRT reported that CVE-2026-132189 and CVE-2026-132190 are patched in SmartOS 11.2.x.x.
- Adtran's PSIRT reported that CVE-2026-132179 and CVE-2026-132184 are patched in SmartOS 12.6.1.1.

### October 10th, 2026
- I reported that CVE-2026-132152 is unpatched in SmartOS 25.6.5.1.
- I reported CVE-2026-132191.

### October 15th, 2026
- Adtran's PSIRT confirmed the existance of CVE-2026-132152 in the latest SmartOS version (26.6.7.1).

### October 22nd, 2026
- Adtran's PSIRT confirmed the existance of CVE-2026-132191 in the latest SmartOS version (26.6.10.1).
- Adtran's PSIRT informed me that another researcher reported an instance of CVE-2026-132192 to them.

### November 9th, 2026
- CERT/CC case VU#368168 opened.

### November 10th, 2026
- Tony Spark added to VU#368168 case.

### December 7th, 2026
- CVE-2026-132192 published.

### December 8th, 2026
- CVE-2026-132152, CVE-2026-132179, CVE-2026-132183, CVE-2026-132184, CVE-2026-132186, CVE-2026-132187, CVE-2026-132188, CVE-2026-132189, CVE-2026-132190 and CVE-2026-132191 published.

### December 15th, 2026
- CERT/CC cases VU#690630 and VU#368168 published.
