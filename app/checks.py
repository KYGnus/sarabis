"""Hardware/disk tests, abnormal-activity detection and report summary (read-only)."""
import collections, glob, json, os, re

BAD_PORTS = {1337, 3333, 4444, 5555, 6667, 14444, 31337}


def add(out, sev, area, title, detail=''):
    out.append({'sev': sev, 'area': area, 'title': title, 'detail': str(detail)[:400]})


def hardware(run, rows, linux, deep):
    f, disks, skipped = [], [], []
    def ok(cmd, t=120):
        o = run(cmd, t)
        return '' if o.startswith('ERROR') else o
    if linux:
        for d in ok("lsblk -dno NAME,TYPE | awk '$2==\"disk\"{print $1}'").split():
            o = ok(f"smartctl -i -H -A -l selftest /dev/{d} 2>&1")
            def num(p):
                m = re.search(p, o, re.M)
                return int(m.group(1).replace(',', '')) if m else None
            health = re.search(r'(?:test result|Health Status):\s*(\S+)', o)
            disk = {'name': d, 'health': health.group(1) if health else 'Not tested',
                    'temp': num(r'(?:Temperature_Celsius(?:\s+\S+){7}|^Temperature:)\s+(\d+)'),
                    'wear': num(r'Percentage Used:\s+(\d+)'), 'speed': ''}
            if not health:
                skipped.append(f'SMART for {d} (needs root and smartmontools; virtual disks often have none)')
            elif disk['health'] not in ('PASSED', 'OK'):
                add(f, 'Critical', 'Disk', f'{d} failed SMART health. Back up now.', disk['health'])
            for label, pat in [('reallocated sectors', r'Reallocated_Sector_Ct(?:\s+\S+){7}\s+(\d+)'),
                               ('pending sectors', r'Current_Pending_Sector(?:\s+\S+){7}\s+(\d+)'),
                               ('uncorrectable sectors', r'Offline_Uncorrectable(?:\s+\S+){7}\s+(\d+)'),
                               ('media errors', r'Media and Data Integrity Errors:\s+([\d,]+)')]:
                if num(pat):
                    add(f, 'Critical' if 'reallocated' not in label else 'High', 'Disk', f'{d}: {num(pat)} {label}')
            if re.search(r'read failure|Completed: .*failure', o):
                add(f, 'Critical', 'Disk', f'{d}: a past self-test failed')
            if (disk['wear'] or 0) >= 80:
                add(f, 'High', 'Disk', f"{d}: {disk['wear']}% of rated life used")
            if deep:
                disk['speed'] = ok(f"LC_ALL=C dd if=/dev/{d} of=/dev/null bs=1M count=256 iflag=direct 2>&1 | tail -1").split(', ')[-1]
            disks.append(disk)
        vols = [(p[6], int(p[5][:-1])) for p in (l.split() for l in ok("df -PT -x tmpfs -x devtmpfs -x squashfs -x overlay").splitlines()[1:]) if len(p) > 6]
        for line in ok("dmesg 2>/dev/null | grep -iE 'I/O error|medium error|EXT4-fs error|XFS.*(error|corrupt)' | tail -10").splitlines():
            add(f, 'Critical', 'Disk', 'Kernel reported a disk or filesystem error', line)
        if re.search(r'\[U*_[U_]*\]', ok('cat /proc/mdstat')):
            add(f, 'Critical', 'Disk', 'Software RAID is degraded')
        temps = [int(t) / 1000 for t in ok('cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null').split() if t.isdigit()]
        info = {'Memory': ok("free -h | awk '/Mem:/{print $3\" used of \"$2}'"),
                'CPU temperature': f'{max(temps):.0f} °C' if temps else 'Not available'}
    else:
        for d in rows("Get-PhysicalDisk|%{$c=$_|Get-StorageReliabilityCounter;[pscustomobject]@{name=$_.FriendlyName;health=\"$($_.HealthStatus)\";temp=$c.Temperature;wear=$c.Wear;errors=$c.ReadErrorsUncorrected}}"):
            disks.append({**d, 'speed': ''})
            if d['health'] != 'Healthy':
                add(f, 'Critical', 'Disk', f"{d['name']} is {d['health']}. Back up now.")
            if d.get('errors'):
                add(f, 'Critical', 'Disk', f"{d['name']}: {d['errors']} uncorrected read errors")
        if not disks:
            skipped.append('Physical disk health (no data returned)')
        vols = [(v['d'], v['p']) for v in rows("Get-Volume|?{$_.DriveLetter -and $_.Size}|%{[pscustomobject]@{d=\"$($_.DriveLetter):\";p=[int](100-100*$_.SizeRemaining/$_.Size)}}")]
        for e in rows("Get-WinEvent -FilterHashtable @{LogName='System';Id=7,11,51,55,153;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 10 -EA 0|%{[pscustomobject]@{m=\"$($_.ProviderName) $($_.Id): $($_.Message)\"}}"):
            add(f, 'High', 'Disk', 'Windows logged a disk or filesystem event', e['m'])
        info = rows("$o=Get-CimInstance Win32_OperatingSystem;[pscustomobject]@{'Free memory (GB)'=[math]::Round($o.FreePhysicalMemory/1MB,1);'CPU load %'=(Get-CimInstance Win32_Processor|measure LoadPercentage -Average).Average}")[0]
    for mount, pct in vols:
        if pct >= 90:
            add(f, 'Critical' if pct >= 97 else 'High', 'Disk', f'{mount} is {pct}% full')
    return {'disks': disks, 'volumes': vols, 'info': info, 'findings': f, 'skipped': skipped}


def activity(run, rows, linux):
    f, skipped, fails, good = [], [], collections.Counter(), set()
    def ok(cmd):
        o = run(cmd, 120)
        return '' if o.startswith('ERROR') else o
    if linux:
        log = ok("(journalctl -u ssh -u sshd --since '7 days ago' --no-pager 2>/dev/null; cat /var/log/auth.log /var/log/secure 2>/dev/null) | grep -E 'sshd.*(Failed|Accepted)' | tail -5000")
        if not log:
            skipped.append('Login history (no readable SSH log entries)')
        for kind, ip in re.findall(r'(Failed|Accepted) \S+ for .*? from (\S+)', log):
            fails[ip] += 1 if kind == 'Failed' else 0
            if kind == 'Accepted':
                good.add(ip)
        peers = ok("ss -tnH state established | awk '{print $4}'").split()
        for line in ok("ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E 'deleted|/tmp/|/dev/shm/' | head -20").splitlines():
            add(f, 'High', 'Process', 'Program running from temp folder or deleted file', line.split(' -> ')[-1])
        for line in ok("grep -rhE '(curl|wget|base64|/dev/tcp)' /etc/crontab /etc/cron.d /var/spool/cron 2>/dev/null | grep -v '^#' | head").splitlines():
            add(f, 'High', 'Persistence', 'Scheduled job downloads or decodes content', line)
        accounts = ok('getent passwd | cut -d: -f1').split()
    else:
        for e in rows("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 2000 -EA 0|%{[pscustomobject]@{ip=\"$($_.Properties[19].Value)\"}}"):
            fails[e['ip']] += 1
        for e in rows("Get-WinEvent -FilterHashtable @{LogName='Security','System';Id=4720,4732,1102,7045;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 30 -EA 0|%{[pscustomobject]@{id=$_.Id;m=($_.Message -split \"`n\")[0]}}"):
            add(f, 'Critical' if e['id'] == 1102 else 'Medium', 'Event log', f"Event {e['id']}: {e['m']}")
        peers = [f"x:{c['RemotePort']}" for c in rows("Get-NetTCPConnection -State Established|select RemotePort")]
        accounts = [u['Name'] for u in rows("Get-LocalUser -EA 0|select Name")]
    for ip, n in fails.most_common(10):
        if n >= 5 and ip in good:
            add(f, 'Critical', 'Login', f'{ip} logged in successfully and also failed {n} times')
        elif n >= 10:
            add(f, 'High', 'Login', f'Possible password guessing: {n} failures from {ip}')
    for p in set(peers):
        port = p.rsplit(':', 1)[-1]
        if port.isdigit() and int(port) in BAD_PORTS:
            add(f, 'High', 'Network', 'Connection to a port often used by malware or miners', p)
    return {'findings': f, 'skipped': skipped, 'accounts': accounts}


def compare(report_dir, r):
    """Flag ports and accounts that are new since the last scan of this host."""
    for path in sorted(glob.glob(os.path.join(report_dir, 'report_*.json')), reverse=True):
        with open(path) as fh:
            old = json.load(fh)
        if old.get('target') != r['target'] or 'activity' not in old:
            continue
        for label, get in [('port', lambda x: {p['port'] for p in x.get('ports', {}).get('open_ports', [])}),
                           ('account', lambda x: set(x.get('activity', {}).get('accounts', [])))]:
            before = get(old)
            for item in (get(r) - before) if before else []:
                add(r['activity']['findings'], 'Medium', 'Change', f'New {label} since last scan: {item}')
        return old.get('timestamp', '')[:16]


def summarize(r):
    part = lambda k: r.get(k) or {}
    f = part('hardware').get('findings', []) + part('activity').get('findings', [])
    for p in part('ports').get('suspicious_ports', []):
        add(f, 'High', 'Network', f"Risky port {p['port']} open ({p.get('service')})", p.get('process'))
    for s in part('services').get('suspicious', []):
        add(f, s['severity'], 'Service', s['service'], '; '.join(s['reasons']))
    for p in part('processes').get('suspicious_processes', [])[:20]:
        add(f, 'Low', 'Process', f"Keyword or load match, PID {p['pid']}", p['command'])
    for c in part('hardening').get('checks', []):
        if c['status'] != 'passed':
            add(f, 'Medium', 'Hardening', c['name'], f"Found {c['result'] or 'nothing'}, expected {c['expected']}")
    order = ['Critical', 'High', 'Medium', 'Low']
    f.sort(key=lambda x: order.index(x['sev']) if x['sev'] in order else 3)
    counts = {s: sum(x['sev'] == s for x in f) for s in order}
    skipped = part('hardware').get('skipped', []) + part('activity').get('skipped', []) + [f'{k} check failed' for k in r.get('incomplete', [])]
    if 'hardware' not in r:
        skipped.append('Disk and activity tests (report made by an older version)')
    verdict = ('Critical issues found' if counts['Critical'] else 'Needs attention' if counts['High']
               else 'Incomplete scan' if skipped else 'No serious issues detected')
    return {'findings': f, 'counts': counts, 'skipped': skipped, 'verdict': verdict}