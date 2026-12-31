# Installing the Moderator School Root CA on Student Devices

To inspect individual HTTPS URLs and page content (e.g., allowing an educational article or video while blocking an unrelated page on the same domain), student devices must trust your school's Moderator Root CA certificate (`moderator-ca.crt`).

Download the certificate directly from your Moderator server:
- Teacher Dashboard: `http://<gateway-ip>:9090/ca.crt`
- Explicit Proxy: `http://<gateway-ip>:8080/ca.crt`
- Or copy directly from `./data/ca/moderator-ca.crt`

---

## Windows (Active Directory GPO, Intune, or Local PowerShell)

### Enterprise / School Fleet (Active Directory GPO)
1. Open **Group Policy Management Console (GPMC)** and edit your student device GPO.
2. Navigate to:
   `Computer Configuration` → `Policies` → `Windows Settings` → `Security Settings` → `Public Key Policies` → `Trusted Root Certification Authorities`
3. Right-click → **Import...** → select `moderator-ca.crt`.
4. Students' Edge, Chrome, and Windows apps will automatically trust the certificate after `gpupdate /force`.

### Single Machine (Admin PowerShell)
```powershell
certutil -addstore -f "Root" moderator-ca.crt
```

### Explicit Proxy (Optional, if not using the Linux eBPF transparent gateway)
Configure Windows Settings → Network & Internet → Proxy → Manual Proxy (`<gateway-ip>:8080`), or deploy a WPAD/PAC file via DHCP Option 252.

---

## macOS (Jamf / MDM or Terminal)

### Enterprise / School Fleet (MDM Configuration Profile)
1. In Jamf Pro / Kandji / Apple School Manager, create a new **Configuration Profile**.
2. Add the **Certificate** payload and upload `moderator-ca.crt`.
3. Deploy to student macOS devices (trusted automatically by Safari, Chrome, and system frameworks).

### Single Machine (Terminal)
```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain moderator-ca.crt
```

---

## Linux (Ubuntu / Debian / Fedora / Arch)

### Ubuntu / Debian
```bash
sudo cp moderator-ca.crt /usr/local/share/ca-certificates/moderator-ca.crt
sudo update-ca-certificates
```

### Fedora / RHEL / Rocky
```bash
sudo cp moderator-ca.crt /etc/pki/ca-trust/source/anchors/moderator-ca.crt
sudo update-ca-trust extract
```

### Chrome / Chromium / Firefox on Linux (NSS database)
```bash
# Install libnss3-tools (Debian/Ubuntu) or nss-tools (Fedora)
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Moderator School Root CA" -i moderator-ca.crt
```

---

## ChromeOS (Google Admin Console)
1. Sign in to **Google Admin Console** → **Devices** → **Networks** → **Certificates**.
2. Click **Add Certificate**, upload `moderator-ca.crt`, and enable **Use this certificate as an HTTPS certificate authority**.
3. Apply to your student Organizational Unit (OU).

---

## Firefox (All Platforms — Enterprise Policy)
Firefox uses its own certificate store unless configured to trust OS root certificates. Deploy `policies.json` to enable OS roots automatically:
```json
{
  "policies": {
    "Certificates": {
      "ImportEnterpriseRoots": true
    }
  }
}
```
- **Windows:** `C:\Program Files\Mozilla Firefox\distribution\policies.json`
- **macOS:** `/Applications/Firefox.app/Contents/Resources/distribution/policies.json`
- **Linux:** `/etc/firefox/policies/policies.json`

---

## TLS Bypass for Pinned Apps
Some OS update services, OCSP responders, banking portals, or MDM endpoints use certificate pinning and break if intercepted. Add those domains to the **TLS Bypass** list in the Moderator Teacher Dashboard (or `policy.initial_bypass_domains` in `config.yaml`). Moderator's DNS filter pushes their resolved IPs directly into the kernel eBPF `bypass_ips` map so their TLS handshakes pass straight through untouched.
