import hashlib
import json
import sqlite3
import time
import uuid


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Store:
    def __init__(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        self.directory = directory
        self.db = sqlite3.connect(directory / 'operations.sqlite3')
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, at REAL, operation TEXT, status TEXT, details TEXT);
            CREATE TABLE IF NOT EXISTS plans (
                id TEXT PRIMARY KEY, created REAL, payload TEXT, status TEXT);
        ''')

    def audit(self, operation, status, details):
        self.db.execute('INSERT INTO audit(at,operation,status,details) VALUES(?,?,?,?)',
                        (time.time(), operation, status, json.dumps(details, ensure_ascii=False)))
        self.db.commit()

    def save_plan(self, payload):
        identifier = uuid.uuid4().hex
        self.db.execute('INSERT INTO plans VALUES(?,?,?,?)',
                        (identifier, time.time(), json.dumps(payload), 'pending'))
        self.db.commit()
        return identifier

    def plan(self, identifier):
        row = self.db.execute('SELECT * FROM plans WHERE id=?', (identifier,)).fetchone()
        if row is None or time.time() - row['created'] > 900:
            raise ValueError('Plan is missing or expired (15 minutes)')
        return dict(row) | {'payload': json.loads(row['payload'])}

    def transition(self, identifier, before, after):
        changed = self.db.execute('UPDATE plans SET status=? WHERE id=? AND status=?', (after, identifier, before)).rowcount
        self.db.commit()
        if changed != 1:
            raise ValueError(f'Plan must be {before}; it cannot be replayed')

    def backup(self, snapshot):
        path = self.directory / f'{time.time_ns()}-{uuid.uuid4().hex}.json'
        path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding='utf-8')
        return {'path': str(path), 'sha256': digest(snapshot)}

    def history(self, limit):
        return [dict(row) for row in self.db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT ?', (limit,))]
