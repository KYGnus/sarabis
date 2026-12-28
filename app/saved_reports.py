"""Adds target, result and severity counts to the Saved Reports page."""
import glob, json, os
from datetime import datetime
from flask import render_template
from flask_login import login_required
import checks


def register(app):
    @login_required
    def list_reports():
        reports = []
        for path in glob.glob(os.path.join(app.config['REPORT_DIR'], 'report_*.json')):
            item = {'id': os.path.basename(path)[7:-5], 'date': datetime.fromtimestamp(os.path.getmtime(path)),
                    'size': os.path.getsize(path), 'target': 'Unknown', 'verdict': 'Unreadable', 'counts': {}}
            try:
                with open(path) as f:
                    data = json.load(f)
                s = checks.summarize(data)
                item.update(target=data.get('target', 'Unknown'), verdict=s['verdict'], counts=s['counts'])
            except Exception:
                app.logger.exception('Could not read %s', path)
            reports.append(item)
        reports.sort(key=lambda r: r['date'], reverse=True)
        return render_template('reports.html', reports=reports)

    app.view_functions['list_reports'] = list_reports