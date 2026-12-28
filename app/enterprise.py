"""One-click quick/deep scan for Linux and Windows targets, with live progress."""
import base64, glob, json, os, re, threading, uuid
import checks as hw
from datetime import datetime
from flask import jsonify, redirect, url_for, render_template, abort, request
from flask_login import login_required

JOBS, BUSY = {}, threading.Lock()
TARGET_KEYS = ('SSH_HOST', 'SSH_PORT', 'SSH_USERNAME', 'SSH_PASSWORD', 'SSH_KEY')


def register(m):
    app, run = m['app'], m['run_command']
    saved = {k: app.config[k] for k in TARGET_KEYS}

    def ps(script):
        script = "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script
        enc = base64.b64encode(script.encode('utf-16le')).decode()
        return run(f"powershell -NoProfile -NonInteractive -EncodedCommand {enc}", 180)

    def rows(script):
        out = ps(f"@({script}) | ConvertTo-Json -Compress")
        if out.startswith('ERROR'):
            raise RuntimeError(out[:300])
        data = json.loads(out) if out else []
        return data if isinstance(data, list) else [data]

    def detect():
        if not m['ssh_manager'].get_connection():
            raise RuntimeError('SSH connection failed. Check host and credentials. Windows needs OpenSSH Server.')
        if run('uname -s').startswith('Linux'):
            return 'Linux'
        caption = ps('(Get-CimInstance Win32_OperatingSystem).Caption')
        if 'Windows' in caption and not caption.startswith('ERROR'):
            return caption
        raise RuntimeError('Unsupported or unreadable operating system')

    # ---------- Windows ----------
    def w_system():
        return rows("$o=Get-CimInstance Win32_OperatingSystem;$c=Get-CimInstance Win32_ComputerSystem;"
                    "[pscustomobject]@{hostname=$env:COMPUTERNAME;os=$o.Caption;kernel=$o.Version;arch=$o.OSArchitecture;"
                    "role=@('','Workstation','Domain Controller','Server')[$o.ProductType];domain=$c.Domain;"
                    "last_boot=\"$($o.LastBootUpTime)\"}")[0]

    def w_ports():
        data = rows("Get-NetTCPConnection -State Listen | %{[pscustomobject]@{address=$_.LocalAddress;"
                    "port=$_.LocalPort;process=(Get-Process -Id $_.OwningProcess -EA 0).ProcessName}}")
        for p in data:
            bad = p['port'] in m['SUSPICIOUS_PORTS'] and p['port'] not in m['COMMON_LEGITIMATE_PORTS']
            p.update(protocol='TCP', risk='Critical' if bad else 'Low', recommendation='Investigate' if bad else 'Verify',
                     service=m['COMMON_LEGITIMATE_PORTS'].get(p['port']) or m['SUSPICIOUS_PORTS'].get(p['port'], 'Unknown'))
        sus = [p for p in data if p['risk'] == 'Critical']
        return {'open_ports': data, 'suspicious_ports': sus, 'statistics': {'total': len(data)}}

    def w_services():
        data = rows("Get-CimInstance Win32_Service -Filter \"State='Running'\" | select Name,PathName")
        sus = [{'service': s['Name'], 'state': 'running', 'severity': 'High', 'fragment': s['PathName'],
                'reasons': ['Runs from a user-writable location']} for s in data
               if re.search(r'\\(temp|appdata|users\\public|programdata)\\', s['PathName'] or '', re.I)]
        return {'suspicious': sus, 'summary': {'total': len(data), 'suspicious': len(sus)}}

    def w_processes():
        data = rows("Get-CimInstance Win32_Process | ?{$_.CommandLine} | select ProcessId,Name,CommandLine")
        rx = r'-enc|-encodedcommand|downloadstring|frombase64|mimikatz|\\temp\\|certutil.+urlcache|mshta|xmrig'
        sus = [{'pid': p['ProcessId'], 'user': '-', 'cpu': 0, 'mem': 0, 'command': p['CommandLine'][:160],
                'reason': 'Suspicious command line'} for p in data
               if re.search(rx, p['CommandLine'], re.I) and 'ProgressPreference' not in p['CommandLine']
               and 'EncodedCommand JABQ' not in p['CommandLine']]
        return {'suspicious_processes': sus, 'summary': {'total': len(data), 'suspicious': len(sus)}}

    def w_hardening():
        data = rows("function c($n,$r,$e){[pscustomobject]@{name=$n;result=\"$r\";expected=\"$e\"}};"
                    "c 'Firewall profiles off' @(Get-NetFirewallProfile|?{!$_.Enabled}).Count 0;"
                    "c 'Defender real-time' (Get-MpComputerStatus).RealTimeProtectionEnabled True;"
                    "c 'SMBv1' (Get-SmbServerConfiguration).EnableSMB1Protocol False;"
                    "c 'RDP network level auth' (gp 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication 1;"
                    "c 'UAC' (gp 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA 1;"
                    "c 'Guest account' (Get-CimInstance Win32_UserAccount -Filter \"LocalAccount=True AND SID LIKE '%-501'\").Disabled True")
        for c in data:
            c.update(status='passed' if c['result'] == c['expected'] else 'failed', critical=True, description=c['name'])
        ok = sum(c['status'] == 'passed' for c in data)
        return {'checks': data, 'summary': {'passed': ok, 'failed': len(data) - ok, 'warning': 0}}

    # ---------- Deep checks: (title, command). Output means "review this". ----------
    linux_deep = [
        ('Running programs deleted from disk', "ls -l /proc/[0-9]*/exe 2>/dev/null | grep deleted"),
        ('Executables in temp folders', "find /tmp /var/tmp /dev/shm -type f -perm /111 2>/dev/null | head -50"),
        ('Unusual SUID files', "find /tmp /var /home /opt /dev/shm -xdev -type f -perm -4000 2>/dev/null | head -50"),
        ('Library preload hooks', "cat /etc/ld.so.preload 2>/dev/null"),
        ('Scheduled jobs', "grep -rhvE '^\\s*(#|$)' /etc/crontab /etc/cron.d /var/spool/cron 2>/dev/null | head -60"),
        ('SSH authorized keys', "find /root /home -name authorized_keys -exec wc -l {} + 2>/dev/null"),
        ('Files changed in /etc (3 days)', "find /etc -type f -mtime -3 2>/dev/null | head -50"),
        ('Recent failed logins', "lastb -n 20 2>/dev/null"),
    ]
    windows_deep = [
        ('Startup registry entries', "'HKLM','HKCU'|%{gp \"$($_):\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" -EA 0}|fl|Out-String"),
        ('Non-Microsoft scheduled tasks', "Get-ScheduledTask|?{$_.TaskPath -notlike '\\Microsoft\\*'}|select TaskName,TaskPath|ft -a|Out-String"),
        ('Local administrators', "net localgroup administrators"),
        ('Defender exclusions', "(Get-MpPreference).ExclusionPath"),
        ('Failed logons (latest 20)', "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 20 -EA 0|select TimeCreated|Out-String"),
        ('Unquoted service paths', "Get-CimInstance Win32_Service|?{$_.PathName -match '^[^\"].* .*\\.exe' -and $_.PathName -notlike 'C:\\Windows\\*'}|%{$_.PathName}"),
    ]

    def scan(job, deep):
        try:
            job['step'] = 'Detecting operating system'
            os_name = detect()
            job['os'] = os_name
            if os_name == 'Linux':
                steps = [('system_info', 'get_system_info'), ('ports', 'scan_ports'), ('services', 'analyze_services'),
                         ('processes', 'analyze_processes'), ('users', 'analyze_users'),
                         ('hardening', 'check_system_hardening'), ('software', 'analyze_software')]
                if deep:
                    steps += [('vulnerabilities', 'scan_vulnerabilities'), ('kernel_modules', 'analyze_kernel_modules')]
                steps = [(k, m[f]) for k, f in steps]
            else:
                steps = [('system_info', w_system), ('ports', w_ports), ('services', w_services),
                         ('processes', w_processes), ('hardening', w_hardening)]
            linux = os_name == 'Linux'
            steps += [('hardware', lambda: hw.hardware(run, rows, linux, deep)),
                      ('activity', lambda: hw.activity(run, rows, linux))]
            checks = (linux_deep if os_name == 'Linux' else windows_deep) if deep else []
            total, results, extra = len(steps) + len(checks), {'timestamp': datetime.now().isoformat()}, []
            done = 0
            def tick(label):
                nonlocal done
                job.update(step=label, pct=int(done / total * 100))
                done += 1
            for key, fn in steps:
                tick(key.replace('_', ' ').capitalize())
                try:
                    results[key] = fn()
                    if 'error' in results[key]:
                        job['failed'].append(key)
                except Exception as e:
                    results[key] = {'error': str(e)}
                    job['failed'].append(key)
            for title, cmd in checks:
                tick(title)
                out = run(cmd, 180) if os_name == 'Linux' else ps(cmd)
                extra.append({'title': title, 'output': out[:4000]})
            results['deep'], results['incomplete'] = extra, job['failed']

            results['target'] = app.config['SSH_HOST']
            if 'findings' in results['activity']:
                results['baseline'] = hw.compare(app.config['REPORT_DIR'], results)
            rid = datetime.now().strftime('%Y%m%d_%H%M%S')
            with open(os.path.join(app.config['REPORT_DIR'], f'report_{rid}.json'), 'w') as f:
                json.dump(results, f, indent=2)
            job.update(pct=100, step='Done', report=rid)
        except Exception as e:
            job['error'] = str(e)
        finally:
            m['ssh_manager'].close_all()
            app.config.update(saved)  # forget the typed password
            BUSY.release()

    @app.route('/scan', methods=['POST'])
    @login_required
    def start_scan():
        if request.headers.get('X-Scan') != '1':  # blocks cross-site form posts
            abort(403)
        t = request.get_json(silent=True) or {}
        host = str(t.get('host', '')).strip() or saved['SSH_HOST']
        user = str(t.get('username', '')).strip() or saved['SSH_USERNAME']
        port = str(t.get('port') or saved['SSH_PORT'])
        password = t.get('password') or ''
        if not re.fullmatch(r'[A-Za-z0-9.:-]{1,253}', host) or not port.isdigit() or not 0 < int(port) < 65536:
            return jsonify(error='Enter a valid IP address or host name and port'), 400
        # never send the saved password or key to a different machine
        if not password and (host, user) != (saved['SSH_HOST'], saved['SSH_USERNAME']):
            return jsonify(error='Enter the password for this target'), 400
        if not BUSY.acquire(blocking=False):
            return jsonify(error='A scan is already running'), 409
        m['ssh_manager'].close_all()
        app.config.update(SSH_HOST=host, SSH_PORT=int(port), SSH_USERNAME=user)
        if password:
            app.config.update(SSH_PASSWORD=password, SSH_KEY=None)
        jid = uuid.uuid4().hex
        JOBS[jid] = {'pct': 0, 'step': 'Connecting', 'failed': []}
        deep = request.args.get('mode') == 'deep'
        threading.Thread(target=scan, args=(JOBS[jid], deep), daemon=True).start()
        return jsonify(id=jid)

    @app.route('/scan/<jid>')
    @login_required
    def scan_status(jid):
        return jsonify(JOBS.get(jid) or {'error': 'Scan not found'})

    @login_required
    def show(report_id):
        path = os.path.join(app.config['REPORT_DIR'], f'report_{report_id}.json')
        if not re.fullmatch(r'\d{8}_\d{6}', report_id) or not os.path.exists(path):
            abort(404)
        with open(path) as f:
            r = json.load(f)
        return render_template('report.html', r=r, rid=report_id, s=hw.summarize(r))

    @login_required
    def latest():
        files = sorted(glob.glob(os.path.join(app.config['REPORT_DIR'], 'report_*.json')))
        return show(report_id=os.path.basename(files[-1])[7:-5]) if files else redirect(url_for('dashboard'))

    app.view_functions.update(view_report_by_id=show, view_report=latest,
                              run_analysis=login_required(lambda: redirect(url_for('dashboard'))))