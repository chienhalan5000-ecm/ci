// Each "ruleid" line must be found, each "ok" line must not. Checked by test_scan.py. This code never runs.
declare const name: string;
declare const db: { query(text: string, values?: unknown[]): void };

// ruleid: ecm-ts-injection
exec('ls ' + name);
// ruleid: ecm-ts-injection
execSync(`ls ${name}`);
// ruleid: ecm-ts-injection
eval(name);
// ruleid: ecm-ts-injection
sql.raw(name);
// ruleid: ecm-ts-injection
db.query(`SELECT * FROM price WHERE name = '${name}'`);
// ruleid: ecm-ts-injection
db.query('SELECT * FROM price ORDER BY ' + name);
// ok: ecm-ts-injection
db.query('SELECT * FROM price WHERE name = $1', [name]);
// ok: ecm-ts-injection
sql`SELECT * FROM price WHERE name = ${name}`;
// ok: ecm-ts-injection
sql.raw('now()');
// ok: ecm-ts-injection
/a/.exec(name);
// ok: ecm-ts-injection
execFile('ls', [name]);

// ruleid: ecm-ts-jwt-none
jwt.verify(name, '', { algorithms: ['none'] });
// ok: ecm-ts-jwt-none
jwt.verify(name, key, { algorithms: ['EdDSA'] });
