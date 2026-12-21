/* =====================================================================
   LogLens by ZynSpectra - Windows Security Event Log Triage Tool

   Everything in this file runs inside the browser. The tool makes NO
   network requests, uses NO cookies and NO browser storage. Uploaded CSV
   content is treated as untrusted text: it is only ever displayed with
   textContent, never as markup.

   Sections
     1. Reference data (Event IDs, severities, scoring weights)
     2. CSV decoding + parsing
     3. Timestamp parsing
     4. Windows message field extraction
     5. Analysis: correlation rules 1-5, scoring, statistics
     6. Filters
     7. User interface
   ===================================================================== */
(function (root) {
  'use strict';

  /* ------------------------------------------------------------------
     1. Reference data
  ------------------------------------------------------------------ */
  const SEVERITIES = ['Informational', 'Low', 'Medium', 'High'];
  const sevRank = (s) => SEVERITIES.indexOf(s);
  const maxSev = (a, b) => (sevRank(a) >= sevRank(b) ? a : b);

  const DEFAULT_SETTINGS = Object.freeze({ threshold: 5, useWindow: true, windowMinutes: 10 });

  // Educational scoring weights. Every alert lists exactly which of these
  // contributed. This is a prioritisation aid, NOT a probability.
  const SCORE = Object.freeze({
    repeatedFailures: 10,
    heavyFailures: 5,
    successAfterFailures: 20,
    sameSourceIp: 5,
    accountCreated: 10,
    createThenGroup: 20,
    privilegedGroup: 25,
    groupChange: 10,
    accountDeleted: 5,
    shortLivedAccount: 10,
    logCleared: 30,
    serviceInstalled: 10,
    riskyServicePath: 15,
    obfuscatedPowerShell: 15
  });

  const PRIVILEGED_GROUPS = [
    'administrators', 'domain admins', 'enterprise admins', 'schema admins',
    'group policy creator owners', 'backup operators', 'account operators',
    'server operators', 'print operators', 'dnsadmins', 'key admins',
    'enterprise key admins'
  ];
  function isPrivilegedGroup(name) {
    if (!name) return false;
    const n = String(name).trim().toLowerCase();
    return PRIVILEGED_GROUPS.indexOf(n) !== -1 || /\badmin(istrator)?s?\b/.test(n);
  }

  const LOGON_TYPES = {
    2: 'Interactive (at the keyboard)', 3: 'Network (e.g. file share)', 4: 'Batch (scheduled task)',
    5: 'Service', 7: 'Unlock', 8: 'Network cleartext', 9: 'New credentials',
    10: 'Remote interactive (RDP)', 11: 'Cached interactive'
  };

  const EVENT_INFO = {
    4740: { name: 'Account locked out', category: 'Authentication', severity: 'Medium', plain: 'An account was locked after too many failed sign-ins.', why: 'An account was locked after too many failed sign-ins.', benign: 'Normal administration or software setup can cause this.', steps: ['Confirm who did it and whether it was expected.', 'Review events just before and after.'] },
    4724: { name: 'Password reset attempted', category: 'Account management', severity: 'Low', plain: 'Someone tried to reset another account’s password.', why: 'Someone tried to reset another account’s password.', benign: 'Normal administration or software setup can cause this.', steps: ['Confirm who did it and whether it was expected.', 'Review events just before and after.'] },
    4698: { name: 'Scheduled task created', category: 'Persistence', severity: 'Medium', plain: 'A scheduled task was created. It can be used to run a program again later.', why: 'A scheduled task was created. It can be used to run a program again later.', benign: 'Normal administration or software setup can cause this.', steps: ['Confirm who did it and whether it was expected.', 'Review events just before and after.'] },
    4719: { name: 'Audit policy changed', category: 'Audit', severity: 'High', plain: 'What Windows records was changed, which can hide activity.', why: 'What Windows records was changed, which can hide activity.', benign: 'Normal administration or software setup can cause this.', steps: ['Confirm who did it and whether it was expected.', 'Review events just before and after.'] },
    4624: {
      name: 'Successful logon', category: 'Authentication', severity: 'Informational',
      plain: 'An account signed in successfully. Extremely common and usually normal. It becomes useful context when it follows many failures or comes from an unexpected place.'
    },
    4625: {
      name: 'Failed logon', category: 'Authentication', severity: 'Low',
      plain: 'A sign-in attempt failed (wrong password, unknown user, locked account...). One failure is normally low priority; many failures for one account deserve a look.'
    },
    4688: {
      name: 'Process created', category: 'Process', severity: 'Informational',
      plain: 'A program was started. Only logged if "process creation auditing" is enabled. Version 1 shows it as context (program, parent program, command line, account) and does not try to detect malware.'
    },
    4720: {
      name: 'User account created', category: 'Account management', severity: 'Medium',
      plain: 'A new user account was created. Often legitimate administration, but every new account should be explainable.',
      why: 'A new account is a new way into the system. Attackers sometimes create accounts so they can return later (persistence), so analysts check that every new account was expected.',
      benign: 'An administrator onboarding an employee, contractor or service account, or an automated provisioning tool.',
      steps: ['Confirm there was a ticket or request for this account.', 'Identify who created it (the "Created by" account).', 'Check whether the new account has logged on, and from where.', 'Check whether it was added to any groups.']
    },
    4726: {
      name: 'User account deleted', category: 'Account management', severity: 'Low',
      plain: 'A user account was deleted. Usually routine clean-up, but deletion can also hide the trail of a temporary account.',
      why: 'Deleting an account removes access, but it can also remove evidence of who did what, or tidy up after a temporary account that should not have existed.',
      benign: 'Offboarding or clean-up of an old or unused account.',
      steps: ['Confirm the deletion was authorised.', 'Identify who deleted it.', 'Check whether the account was recently created or recently active.', 'Review earlier activity by that account if logs allow.']
    },
    4728: {
      name: 'Member added to global security group', category: 'Privilege change', severity: 'Medium',
      plain: 'Someone was added to a domain-wide (global) security group. Group membership decides what an account may do.',
      why: 'Group membership decides what an account is allowed to do. Adding an account to a group, especially an administrative one, can grant powerful access immediately.',
      benign: 'Routine access changes after a role change, a new joiner, or a helpdesk request.',
      steps: ['Confirm there was an approved request for this change.', 'Identify who made the change.', 'Review what the added account did afterwards.', 'Check the current members of the group.']
    },
    4732: {
      name: 'Member added to local security group', category: 'Privilege change', severity: 'Medium',
      plain: 'Someone was added to a security group on one computer (for example the local Administrators group).',
      why: 'Group membership decides what an account is allowed to do. Adding an account to a group, especially an administrative one, can grant powerful access immediately.',
      benign: 'Routine access changes after a role change, a new joiner, or a helpdesk request.',
      steps: ['Confirm there was an approved request for this change.', 'Identify who made the change.', 'Review what the added account did afterwards.', 'Check the current members of the group.']
    },
    1102: {
      name: 'Security audit log cleared', category: 'Audit / defence evasion', severity: 'High',
      plain: 'The Security log was erased. Sometimes routine maintenance, but also something attackers do to remove evidence, so it is normally investigated.',
      why: 'This event means the Windows Security audit log was cleared. This can happen during legitimate maintenance, but because attackers may clear logs to remove evidence, it should normally be investigated.',
      benign: 'Planned log maintenance, a log-size clean-up, or a lab or test machine being reset.',
      steps: ['Identify which account cleared the log (the "Cleared by" account).', 'Check for a change ticket or maintenance window.', 'Look for events just before the clear in any forwarded or backed-up logs (SIEM, log server).', 'Review what else that account did around the same time.']
    },
    4104: {
      name: 'PowerShell script block logged', category: 'PowerShell', severity: 'Informational',
      plain: 'PowerShell recorded the text of a script or command it ran (found in the PowerShell Operational log). PowerShell itself is normal and widely used by administrators.'
    },
    7045: {
      name: 'Service installed', category: 'Service', severity: 'Medium',
      plain: 'A new Windows service was installed (found in the System log). Often software being installed, but services can also be used to persist after a reboot.',
      why: 'A service runs in the background, often with high privileges and automatically at start-up. Attackers can install services to survive reboots (persistence), so new services are worth a quick check.',
      benign: 'Installing legitimate software, drivers or updates.',
      steps: ['Check the service name and file path look recognisable.', 'Verify the file (publisher, signature, hash).', 'Find what installed it (look for related 4688 and 4624 events).', 'Check whether the path is a user-writable folder.']
    }
  };

  // The beginner reference list (kept short on purpose).
  const REFERENCE_IDS = [4624, 4625, 4688, 4720, 4726, 4728, 4732, 1102, 4104, 7045];

  const COLUMN_ALIASES = {
    eventId: ['eventid', 'id', 'eventidnumber', 'eventcode'],
    time: ['dateandtime', 'datetime', 'timecreated', 'timegenerated', 'timestamp', 'systemtime', 'time', 'date'],
    level: ['level', 'levelname', 'leveldisplayname', 'severity'],
    source: ['source', 'providername', 'provider', 'sourcename'],
    task: ['taskcategory', 'taskdisplayname', 'task', 'category'],
    user: ['user', 'username', 'userid'],
    computer: ['computer', 'computername', 'machinename', 'hostname', 'host'],
    keywords: ['keywords', 'keyworddisplaynames'],
    message: ['message', 'description', 'details', 'eventdata', 'text']
  };

  /* ------------------------------------------------------------------
     2. CSV decoding + parsing
  ------------------------------------------------------------------ */
  function decodeBytes(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let enc = 'utf-8';
    if (u8.length >= 2 && u8[0] === 0xFF && u8[1] === 0xFE) enc = 'utf-16le';
    else if (u8.length >= 2 && u8[0] === 0xFE && u8[1] === 0xFF) enc = 'utf-16be';
    else if (u8.length >= 4) {
      // BOM-less UTF-16 contains many zero bytes in ASCII-heavy text.
      let even = 0, odd = 0;
      const n = Math.min(u8.length, 400);
      for (let i = 0; i < n; i++) { if (u8[i] === 0) { if (i % 2) odd++; else even++; } }
      if (odd > n / 4) enc = 'utf-16le';
      else if (even > n / 4) enc = 'utf-16be';
    }
    return new TextDecoder(enc).decode(u8).replace(/^﻿/, '');
  }

  function detectDelimiter(text) {
    const counts = { ',': 0, ';': 0, '\t': 0 };
    let inQ = false;
    for (let i = 0; i < text.length && i < 20000; i++) {
      const c = text[i];
      if (c === '"') { inQ = !inQ; continue; }
      if (inQ) continue;
      if (c === '\n' || c === '\r') break;
      if (c in counts) counts[c]++;
    }
    let best = ',';
    for (const d of [';', '\t']) { if (counts[d] > counts[best]) best = d; }
    return best;
  }

  // Small RFC-4180 style parser: handles quoted fields, doubled quotes and
  // line breaks inside quotes (Event Viewer messages are multi-line).
  function parseCSV(text, delimiter) {
    const rows = [];
    let row = [], field = '', inQuotes = false, i = 0;
    const n = text.length;
    while (i < n) {
      const c = text[i];
      if (inQuotes) {
        if (c === '"') {
          if (text[i + 1] === '"') { field += '"'; i += 2; continue; }
          inQuotes = false; i++; continue;
        }
        field += c; i++; continue;
      }
      if (c === '"' && field === '') { inQuotes = true; i++; continue; }
      if (c === delimiter) { row.push(field); field = ''; i++; continue; }
      if (c === '\r') {
        if (text[i + 1] === '\n') { i++; continue; }
        row.push(field); rows.push(row); row = []; field = ''; i++; continue;
      }
      if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; i++; continue; }
      field += c; i++;
    }
    const unterminated = inQuotes;
    if (field !== '' || row.length) { row.push(field); rows.push(row); }
    return { rows, unterminated };
  }

  const normHeader = (s) => String(s == null ? '' : s).replace(/^﻿/, '').toLowerCase().replace(/[^a-z0-9]/g, '');

  /* ------------------------------------------------------------------
     3. Timestamp parsing
  ------------------------------------------------------------------ */
  const RE_ISO = /^\s*(\d{4})[-\/.](\d{1,2})[-\/.](\d{1,2})(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,]\d+)?)?\s*(AM|PM)?)?\s*(Z|[+-]\d{2}:?\d{2})?\s*$/i;
  const RE_LOCAL = /^\s*(\d{1,2})([\/.\-])(\d{1,2})[\/.\-](\d{4})(?:[,\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?)?\s*$/i;

  function buildUtc(y, mo, d, h, mi, s, ampm, offsetMin) {
    h = h || 0; mi = mi || 0; s = s || 0;
    if (ampm) {
      if (h < 1 || h > 12) return null;
      const pm = ampm.toUpperCase() === 'PM';
      h = (h % 12) + (pm ? 12 : 0);
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
    const t = Date.UTC(y, mo - 1, d, h, mi, s);
    const check = new Date(t);
    if (check.getUTCMonth() !== mo - 1) return null; // e.g. 31 Feb
    return t - (offsetMin || 0) * 60000;
  }

  function parseOffset(str) {
    if (!str || /^z$/i.test(str)) return 0;
    const m = /^([+-])(\d{2}):?(\d{2})$/.exec(str);
    if (!m) return 0;
    return (m[1] === '-' ? -1 : 1) * (parseInt(m[2], 10) * 60 + parseInt(m[3], 10));
  }

  // Looks at every day/month style date in the file to decide whether it is
  // day-first (31/12/2026) or month-first (12/31/2026).
  function detectDateOrder(rawTimes) {
    let dayFirstProof = false, monthFirstProof = false, sawLocal = false, dotted = false;
    for (const raw of rawTimes) {
      const m = RE_LOCAL.exec(raw || '');
      if (!m) continue;
      sawLocal = true;
      const a = parseInt(m[1], 10), b = parseInt(m[3], 10);
      if (m[2] === '.') dotted = true;
      if (a > 12) dayFirstProof = true;
      if (b > 12) monthFirstProof = true;
    }
    if (!sawLocal) return { dayFirst: false, ambiguous: false };
    if (dayFirstProof && !monthFirstProof) return { dayFirst: true, ambiguous: false };
    if (monthFirstProof && !dayFirstProof) return { dayFirst: false, ambiguous: false };
    if (dayFirstProof && monthFirstProof) return { dayFirst: false, ambiguous: false, conflict: true };
    const local = new Intl.DateTimeFormat().formatToParts(new Date()).map((p) => p.type).filter((t) => t === 'day' || t === 'month')[0] === 'day';
    return { dayFirst: dotted || local, ambiguous: true };
  }

  function parseTimestamp(raw, dayFirst) {
    if (raw == null) return null;
    const str = String(raw);
    let m = RE_ISO.exec(str);
    if (m) {
      return buildUtc(+m[1], +m[2], +m[3], m[4] ? +m[4] : 0, m[5] ? +m[5] : 0, m[6] ? +m[6] : 0, m[7], parseOffset(m[8]));
    }
    m = RE_LOCAL.exec(str);
    if (m) {
      const a = +m[1], b = +m[3], y = +m[4];
      const day = dayFirst ? a : b, mon = dayFirst ? b : a;
      return buildUtc(y, mon, day, m[5] ? +m[5] : 0, m[6] ? +m[6] : 0, m[7] ? +m[7] : 0, m[8], 0);
    }
    return null;
  }

  function formatDuration(ms) {
    if (ms == null || !isFinite(ms)) return '';
    const s = Math.round(Math.abs(ms) / 1000);
    if (s < 60) return s + ' second' + (s === 1 ? '' : 's');
    const m = Math.floor(s / 60), rs = s % 60;
    if (m < 60) return m + ' min' + (rs ? ' ' + rs + ' s' : '');
    const h = Math.floor(m / 60), rm = m % 60;
    if (h < 48) return h + ' h' + (rm ? ' ' + rm + ' min' : '');
    return Math.round(h / 24) + ' days';
  }

  /* ------------------------------------------------------------------
     4. Windows message field extraction
     Event Viewer messages look like:
         Subject:
             Account Name:   WS01$
         New Logon:
             Account Name:   jsmith
     We read them as (section, key, value) triples.
  ------------------------------------------------------------------ */
  function parseMessageFields(message) {
    const fields = [];
    let section = '';
    const lines = String(message || '').split(/\r\n|\r|\n/);
    for (const raw of lines) {
      if (!raw.trim()) continue;
      const m = /^\s*([^:]{1,60}?):[ \t]*(.*)$/.exec(raw);
      if (!m) continue;
      const key = m[1].trim().toLowerCase();
      const val = m[2].trim();
      if (val === '') { section = key; continue; }
      fields.push({ s: section, k: key, v: val });
    }
    return fields;
  }

  const isEmptyVal = (v) => {
    if (v == null) return true;
    const t = String(v).trim().toLowerCase();
    return t === '' || t === '-' || t === 'n/a' || t === 'null sid' || t === '(null)';
  };
  function getField(fields, sections, key) {
    for (const f of fields) {
      if (f.k === key && (!sections || sections.indexOf(f.s) !== -1) && !isEmptyVal(f.v)) return f.v;
    }
    return null;
  }
  function lastField(fields, key) {
    for (let i = fields.length - 1; i >= 0; i--) {
      if (fields[i].k === key && !isEmptyVal(fields[i].v)) return fields[i].v;
    }
    return null;
  }

  // CN=bob,CN=Users,DC=lab -> bob      LAB\bob -> bob
  function cleanAccount(name) {
    if (isEmptyVal(name)) return null;
    let n = String(name).trim();
    const cn = /^CN=([^,]+)/i.exec(n);
    if (cn) n = cn[1].trim();
    return n || null;
  }
  function accountKey(name) {
    if (!name) return null;
    let n = String(name).toLowerCase().trim();
    if (n.indexOf('\\') !== -1) n = n.split('\\').pop();
    if (n.indexOf('@') > 0) n = n.split('@')[0];
    return n || null;
  }
  const looksLikeSid = (v) => typeof v === 'string' && /^S-1-\d+(-\d+)+$/i.test(v.trim());

  function analyseScript(text) {
    // Heuristics only. They point at text that is hard to read; they do not
    // prove anything malicious.
    const hits = [];
    if (!text) return hits;
    if (/(^|\s)-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/i.test(text)) hits.push('uses an encoded command flag (-EncodedCommand)');
    if (/FromBase64String/i.test(text)) hits.push('decodes Base64 text at run time (FromBase64String)');
    if (/[A-Za-z0-9+\/]{100,}={0,2}/.test(text)) hits.push('contains a very long Base64-like string');
    if ((text.match(/`/g) || []).length >= 10) hits.push('contains many backtick characters (a common obfuscation style)');
    if ((text.match(/\[char\]/gi) || []).length >= 5) hits.push('builds text from many [char] codes');
    return hits;
  }

  function extractDetails(ev) {
    const f = parseMessageFields(ev.message);
    const id = ev.id;
    const setAcct = (name, domain, sid) => {
      ev.account = cleanAccount(name);
      ev.domain = isEmptyVal(domain) ? null : domain;
      ev.sid = looksLikeSid(sid) ? sid.trim() : null;
    };
    const subj = (secs) => {
      ev.actor = cleanAccount(getField(f, secs || ['subject'], 'account name'));
    };

    const lt = getField(f, null, 'logon type');
    if (lt && /^\d+$/.test(lt)) ev.logonType = parseInt(lt, 10);
    ev.srcIp = getField(f, null, 'source network address');
    ev.workstation = getField(f, null, 'workstation name');

    if (id === 4624) {
      const s = ['new logon'];
      setAcct(getField(f, s, 'account name') || lastField(f, 'account name'),
        getField(f, s, 'account domain') || lastField(f, 'account domain'),
        getField(f, s, 'security id'));
    } else if (id === 4625) {
      const s = ['account for which logon failed'];
      setAcct(getField(f, s, 'account name') || lastField(f, 'account name'),
        getField(f, s, 'account domain') || lastField(f, 'account domain'),
        getField(f, s, 'security id'));
    } else if (id === 4720) {
      const s = ['new account'];
      setAcct(getField(f, s, 'account name') || getField(f, null, 'sam account name'),
        getField(f, s, 'account domain'), getField(f, s, 'security id'));
      subj();
    } else if (id === 4726) {
      const s = ['target account'];
      setAcct(getField(f, s, 'account name'), getField(f, s, 'account domain'), getField(f, s, 'security id'));
      subj();
    } else if (id === 4728 || id === 4732) {
      const s = ['member'];
      setAcct(getField(f, s, 'account name'), null, getField(f, s, 'security id'));
      ev.group = getField(f, ['group'], 'group name');
      ev.groupDomain = getField(f, ['group'], 'group domain');
      ev.privileged = isPrivilegedGroup(ev.group);
      subj();
    } else if (id === 1102) {
      subj();
      ev.actor = ev.actor || cleanAccount(lastField(f, 'account name'));
      ev.account = ev.actor; // who performed the clear
    } else if (id === 4688) {
      ev.account = cleanAccount(getField(f, ['creator subject'], 'account name') || getField(f, ['subject'], 'account name'));
      ev.domain = getField(f, ['creator subject'], 'account domain') || getField(f, ['subject'], 'account domain');
      ev.process = {
        name: getField(f, null, 'new process name'),
        parent: getField(f, null, 'creator process name') || getField(f, null, 'parent process name'),
        cmd: getField(f, null, 'process command line')
      };
    } else if (id === 4104) {
      const m = /Creating Scriptblock text \(\d+ of \d+\):\s*([\s\S]*?)\s*ScriptBlock ID:/i.exec(ev.message || '');
      ev.script = (m ? m[1] : String(ev.message || '').split(/\r\n|\r|\n/).slice(1).join('\n')).trim();
      ev.scriptFlags = analyseScript(ev.script);
    } else if (id === 7045) {
      ev.service = {
        name: getField(f, null, 'service name'),
        file: getField(f, null, 'service file name'),
        account: getField(f, null, 'service account'),
        startType: getField(f, null, 'service start type')
      };
    }
    if (ev.account === undefined) ev.account = null;
    ev.accKey = accountKey(ev.account);
  }

  /* ------------------------------------------------------------------
     CSV -> events
  ------------------------------------------------------------------ */
  function fail(result, message) {
    result.ok = false;
    result.error = message;
    return result;
  }

  function parseEventCsv(text) {
    const result = { ok: false, error: null, warnings: [], events: [], meta: {} };
    try {
      if (typeof text !== 'string' || text.trim() === '') {
        return fail(result, 'The file is empty. Export some events from Event Viewer (or use the PowerShell method) and try again.');
      }
      if (text.slice(0, 4000).indexOf('\u0000') !== -1) {
        return fail(result, 'This does not look like a text CSV file (it seems to be binary). Raw .evtx files are not supported in Version 1: please export to CSV first.');
      }
      const delimiter = detectDelimiter(text);
      const parsed = parseCSV(text, delimiter);
      const rows = parsed.rows.filter((r) => r.some((c) => String(c).trim() !== ''));
      if (rows.length === 0) return fail(result, 'No readable rows were found in this file.');

      const headerNames = rows[0].map((h) => String(h).replace(/^﻿/, '').trim());
      const header = headerNames.map(normHeader);
      const colIdx = {};
      const columnMap = {};
      for (const field of Object.keys(COLUMN_ALIASES)) {
        for (const alias of COLUMN_ALIASES[field]) {
          const i = header.indexOf(alias);
          if (i !== -1) { colIdx[field] = i; columnMap[field] = headerNames[i]; break; }
        }
      }
      if (colIdx.eventId === undefined) {
        return fail(result, 'No "Event ID" column was found, so events cannot be recognised. Columns found: ' +
          (headerNames.filter(Boolean).join(', ') || '(none)') +
          '. Expected a column called Event ID, EventID, Id or similar.');
      }

      let dataRows = rows.slice(1);
      let droppedTail = 0;
      if (parsed.unterminated && dataRows.length > 0) {
        dataRows = dataRows.slice(0, -1);
        droppedTail = 1;
        result.warnings.push('The file looks malformed: a quoted value was never closed, so the final row (and anything after it) was ignored.');
      }

      const H = header.length;
      let ragged = 0, invalid = 0;
      const recs = [];
      const cell = (row, field) => (colIdx[field] === undefined ? '' : String(row[colIdx[field]] == null ? '' : row[colIdx[field]]));
      for (let r = 0; r < dataRows.length; r++) {
        let row = dataRows[r];
        if (row.length > H) { row = row.slice(0, H - 1).concat([row.slice(H - 1).join(delimiter)]); ragged++; }
        else if (row.length < H) { row = row.concat(new Array(H - row.length).fill('')); ragged++; }
        const idStr = cell(row, 'eventId').trim();
        if (!/^\d{1,6}$/.test(idStr)) { invalid++; continue; }
        recs.push({
          row, rowNumber: r + 2, id: parseInt(idStr, 10),
          tsRaw: cell(row, 'time').trim()
        });
      }
      if (recs.length === 0) {
        return fail(result, 'No rows with a numeric Event ID were found. Columns found: ' + headerNames.join(', ') + '.');
      }
      if (invalid > 0) result.warnings.push(invalid + ' row' + (invalid === 1 ? '' : 's') + ' had a missing or non-numeric Event ID and ' + (invalid === 1 ? 'was' : 'were') + ' skipped.');
      if (ragged > 0) result.warnings.push(ragged + ' row' + (ragged === 1 ? ' had' : 's had') + ' an unexpected number of columns (often unquoted commas in the Message); extra text was merged into the last column.');

      // ---- timestamps
      const hasTimeCol = colIdx.time !== undefined;
      const order = detectDateOrder(recs.map((x) => x.tsRaw));
      let parsedCount = 0;
      for (const x of recs) {
        x.ts = hasTimeCol ? parseTimestamp(x.tsRaw, order.dayFirst) : null;
        if (x.ts != null) parsedCount++;
      }
      const timeReliable = hasTimeCol && parsedCount / recs.length >= 0.9;
      if (!hasTimeCol) {
        result.warnings.push('No date/time column was found. Time-window analysis and the timeline are disabled, and events are assumed to be newest-first (the Event Viewer default).');
      } else if (!timeReliable) {
        result.warnings.push('Timestamps could not be read reliably (' + parsedCount + ' of ' + recs.length + ' parsed). Time-window analysis is disabled; events are assumed to be newest-first and are reversed into chronological order. Sequence-based findings may be wrong.');
      } else if (parsedCount < recs.length) {
        result.warnings.push((recs.length - parsedCount) + ' event(s) had an unreadable timestamp and are placed next to their neighbours in the file.');
      }
      if (timeReliable && order.ambiguous) {
        result.warnings.push('Dates such as 03/10/2026 can mean 3 October or 10 March, and every date in this file is ambiguous. Your computer\'s regional order was assumed. If your computer uses day-first dates, use the PowerShell export, which writes unambiguous yyyy-mm-dd dates.');
      }
      if (timeReliable && order.conflict) {
        result.warnings.push('The file mixes day-first and month-first dates. Some timestamps may be wrong.');
      }

      // ---- direction: Event Viewer exports newest-first
      let firstTs = null, lastTs = null;
      for (const x of recs) { if (x.ts != null) { firstTs = x.ts; break; } }
      for (let i = recs.length - 1; i >= 0; i--) { if (recs[i].ts != null) { lastTs = recs[i].ts; break; } }
      let newestFirst = true, directionAssumed = true;
      if (timeReliable && firstTs != null && lastTs != null && firstTs !== lastTs) {
        newestFirst = firstTs > lastTs; directionAssumed = false;
      }
      const n = recs.length;
      const events = recs.map((x, i) => {
        const msg = cell(x.row, 'message');
        const ev = {
          id: x.id, rowNumber: x.rowNumber, tsRaw: x.tsRaw, ts: x.ts,
          level: cell(x.row, 'level'), source: cell(x.row, 'source'), task: cell(x.row, 'task'),
          user: cell(x.row, 'user'), computer: cell(x.row, 'computer'), keywords: cell(x.row, 'keywords'),
          message: msg,
          seq: newestFirst ? n - 1 - i : i,
          account: null, accKey: null, sid: null, domain: null, actor: null, srcIp: null, workstation: null,
          logonType: null, group: null, privileged: false, process: null, service: null, script: null,
          scriptFlags: [], alertIds: []
        };
        extractDetails(ev);
        const info = EVENT_INFO[ev.id];
        ev.known = !!info;
        ev.name = info ? info.name : 'Not in Version 1 reference';
        ev.category = info ? info.category : 'Other';
        ev.baseSeverity = info ? info.severity : 'Informational';
        if ((ev.id === 4728 || ev.id === 4732) && ev.privileged) ev.baseSeverity = 'High';
        ev.severity = ev.baseSeverity;
        return ev;
      });

      // ---- order: chronological, ties broken by file position
      if (timeReliable) {
        let carry = null;
        const chrono = events.slice().sort((a, b) => a.seq - b.seq);
        for (const ev of chrono) { if (ev.ts != null) carry = ev.ts; ev.t = ev.ts != null ? ev.ts : carry; }
        let back = null;
        for (let i = chrono.length - 1; i >= 0; i--) {
          if (chrono[i].t == null) chrono[i].t = back; else back = chrono[i].t;
        }
        events.sort((a, b) => (a.t - b.t) || (a.seq - b.seq));
      } else {
        for (const ev of events) ev.t = null;
        events.sort((a, b) => a.seq - b.seq);
      }
      events.forEach((ev, i) => { ev.order = i; });

      // ---- resolve "member" SIDs to names using account-creation / logon events
      const sidName = new Map();
      for (const ev of events) { if (ev.sid && ev.account && !sidName.has(ev.sid)) sidName.set(ev.sid, ev.account); }
      for (const ev of events) {
        if (!ev.account && ev.sid && sidName.has(ev.sid)) {
          ev.account = sidName.get(ev.sid);
          ev.accKey = accountKey(ev.account);
          ev.accountResolved = true;
        }
      }

      // ---- extra warnings about extraction
      const hasMessage = colIdx.message !== undefined;
      if (!hasMessage) {
        result.warnings.push('No Message column was found. Event IDs can be counted, but account names, IP addresses and group names live inside the message, so most correlation rules cannot run. Use the PowerShell export described in the README to include messages.');
      } else {
        const logons = events.filter((e) => e.id === 4624 || e.id === 4625);
        if (logons.length && logons.every((e) => !e.account)) {
          result.warnings.push('Account names could not be extracted from the logon messages (non-English Windows or an unusual format?). Logon correlation rules need account names and will not run.');
        }
      }

      result.ok = true;
      result.events = events;
      result.meta = {
        delimiter, columns: headerNames, columnMap, rowsRead: dataRows.length + droppedTail,
        eventsParsed: events.length, rowsSkipped: invalid + droppedTail, raggedRows: ragged,
        hasTimeColumn: hasTimeCol, timeParsed: parsedCount, timeReliable,
        dayFirst: order.dayFirst, dateAmbiguous: !!order.ambiguous,
        newestFirst, directionAssumed, hasMessage
      };
      return result;
    } catch (err) {
      return fail(result, 'The file could not be read safely (' + (err && err.message ? err.message : 'unknown error') + '). It may be corrupted or not a CSV export.');
    }
  }


  /* ------------------------------------------------------------------
     5. Analysis: correlation rules, scoring, statistics
  ------------------------------------------------------------------ */
  function normalizeSettings(s) {
    const o = Object.assign({}, DEFAULT_SETTINGS, s || {});
    let t = parseInt(o.threshold, 10);
    if (!isFinite(t) || t < 2) t = DEFAULT_SETTINGS.threshold;
    let w = parseInt(o.windowMinutes, 10);
    if (!isFinite(w) || w < 1) w = DEFAULT_SETTINGS.windowMinutes;
    return { threshold: t, useWindow: !!o.useWindow, windowMinutes: w };
  }

  const uniq = (arr) => Array.from(new Set(arr.filter((x) => x != null && x !== '')));
  const quote = (s) => '“' + s + '”';
  const plural = (n, one, many) => n + ' ' + (n === 1 ? one : (many || one + 's'));

  function rangeText(evs) {
    const withTs = evs.filter((e) => e.tsRaw);
    if (!withTs.length) return null;
    const a = withTs[0], b = withTs[withTs.length - 1];
    let txt = a.tsRaw === b.tsRaw ? a.tsRaw : a.tsRaw + ' → ' + b.tsRaw;
    if (a.t != null && b.t != null && b.t > a.t) txt += ' (' + formatDuration(b.t - a.t) + ')';
    return txt;
  }

  function sequenceText(evs) {
    const ids = evs.map((e) => String(e.id));
    if (ids.length <= 8) return ids.join(' → ');
    const out = [];
    for (const id of ids) {
      const last = out[out.length - 1];
      if (last && last.id === id) last.n++; else out.push({ id, n: 1 });
    }
    return out.map((x) => (x.n > 1 ? x.id + ' ×' + x.n : x.id)).join(' → ');
  }

  function sortedByOrder(evs) { return evs.slice().sort((a, b) => a.order - b.order); }

  // Finds bursts of failures: at least `threshold` failures inside any
  // `windowMs` span (or, when no window is used, all failures for the account).
  function findBursts(fails, threshold, windowMs) {
    const n = fails.length;
    if (n < threshold) return [];
    if (windowMs == null) return [fails.slice()];
    const inBurst = new Array(n).fill(false);
    let marked = -1;
    for (let j = 0; j + threshold - 1 < n; j++) {
      const end = j + threshold - 1;
      if (fails[end].t - fails[j].t <= windowMs) {
        for (let k = Math.max(j, marked + 1); k <= end; k++) inBurst[k] = true;
        marked = Math.max(marked, end);
      }
    }
    const bursts = [];
    let cur = null;
    for (let i = 0; i < n; i++) {
      if (!inBurst[i]) { cur = null; continue; }
      if (cur && fails[i].t - fails[i - 1].t <= windowMs) cur.push(fails[i]);
      else { cur = [fails[i]]; bursts.push(cur); }
    }
    return bursts.filter((b) => b.length >= threshold);
  }

  function logonContext(evs) {
    const ips = uniq(evs.map((e) => e.srcIp));
    const ws = uniq(evs.map((e) => e.workstation));
    const types = uniq(evs.map((e) => e.logonType)).map((t) => t + (LOGON_TYPES[t] ? ' (' + LOGON_TYPES[t] + ')' : ''));
    return { ips, ws, types };
  }

  function buildLogonAlert(burst, successList, s, windowMs) {
    const first = burst[0], last = burst[burst.length - 1];
    const n = burst.length;
    const acct = first.account;
    let success = null, late = null;
    for (const e of successList) { if (e.order > last.order) { success = e; break; } }
    if (success && windowMs != null && success.t != null && last.t != null && success.t - last.t > windowMs) {
      late = success; success = null;
    }
    const ctx = logonContext(burst);
    const score = [{ points: SCORE.repeatedFailures, label: 'repeated failed logons (' + n + ' ≥ threshold ' + s.threshold + ')' }];
    if (n >= s.threshold * 3) score.push({ points: SCORE.heavyFailures, label: 'failure volume at least 3× the threshold' });

    const where = windowMs != null ? 'within a ' + s.windowMinutes + '-minute window' : 'in the uploaded data (no time window applied)';
    let observed = quote(acct) + ' had ' + plural(n, 'failed logon attempt') + ' (Event ID 4625) ' + where + '.';
    if (ctx.ips.length) observed += ' Source IP' + (ctx.ips.length > 1 ? 's' : '') + ': ' + ctx.ips.join(', ') + '.';
    if (ctx.ws.length) observed += ' Source workstation' + (ctx.ws.length > 1 ? 's' : '') + ': ' + ctx.ws.join(', ') + '.';
    if (ctx.types.length) observed += ' Logon type: ' + ctx.types.join(', ') + '.';

    let alert;
    if (success) {
      score.push({ points: SCORE.successAfterFailures, label: 'successful logon (4624) following the failures' });
      const burstIps = uniq(burst.map((e) => e.srcIp));
      const sameIp = !!(success.srcIp && burstIps.indexOf(success.srcIp) !== -1);
      if (sameIp) score.push({ points: SCORE.sameSourceIp, label: 'successful logon came from the same source IP as the failures' });
      observed += ' A successful logon (Event ID 4624) for the same account followed' +
        (last.t != null && success.t != null ? ' ' + formatDuration(success.t - last.t) + ' after the last failure' : '') + '.';
      if (success.srcIp) observed += ' Success source IP: ' + success.srcIp + (sameIp ? ' (same as the failures).' : ' (different from the failures).');
      if (success.logonType != null) observed += ' Success logon type: ' + success.logonType + (LOGON_TYPES[success.logonType] ? ' (' + LOGON_TYPES[success.logonType] + ')' : '') + '.';
      const strong = windowMs != null;
      alert = {
        rule: 2, name: 'Possible Password Guessing Followed by Successful Login',
        severity: strong ? 'High' : 'Medium',
        why: 'Multiple failed login attempts followed by a successful login can indicate that a password was eventually guessed. This finding supersedes the plain "Repeated Failed Logons" finding for the same burst.' +
          (strong ? '' : ' Severity is Medium because timing could not be checked (no usable time window), so the success may be unrelated to the failures.'),
        benign: 'The legitimate user may simply have entered the wrong password several times before getting it right.',
        steps: [
          'Verify the source device and IP address: is it expected for this user?',
          'Check whether the device belongs to the user.',
          'Review what happened after the successful login (process creation, account or group changes).',
          'Look for authentication attempts against other accounts from the same source.',
          'Review endpoint or MFA telemetry where available.'
        ],
        events: burst.concat([success]),
        extra: [['Failed logins', String(n)], ['Successful login', 'Yes']]
      };
    } else {
      if (late) observed += ' A successful logon for this account was seen ' + formatDuration(late.t - last.t) + ' after the last failure, which is outside the ' + s.windowMinutes + '-minute window, so it was not treated as part of the same sequence.';
      alert = {
        rule: 1, name: 'Repeated Failed Logons', severity: 'Medium',
        why: 'Repeated authentication failures may indicate password guessing, but could also be caused by a legitimate user entering the wrong password or an application using outdated credentials.',
        benign: 'A user who forgot or mistyped a password; an expired or changed password still saved in a service, scheduled task, mapped drive or phone mail app; or an application retrying with old credentials.',
        steps: [
          'Identify the source system (source IP / workstation): is it expected?',
          'Review the affected account: is it a real user, a service account, or one that does not exist?',
          'Check whether the failures were followed by a successful login.',
          'Determine whether other accounts were targeted from the same source.',
          'Review MFA or endpoint telemetry if available.'
        ],
        events: burst.slice(),
        extra: [['Failures', String(n)], ['Failure threshold', String(s.threshold)]]
      };
    }
    alert.account = acct;
    alert.observed = observed;
    alert.score = score;
    return alert;
  }

  function isRiskyServicePath(file) {
    if (!file) return false;
    return /\\(temp|appdata|users\\public)\\|%temp%|^\s*"?(cmd|powershell|pwsh|wscript|cscript|mshta)(\.exe)?\b|\\(cmd|powershell|pwsh|wscript|cscript|mshta)\.exe/i.test(file);
  }

  function analyze(events, userSettings, meta) {
    const s = normalizeSettings(userSettings);
    const timeOk = !!(meta && meta.timeReliable);
    const windowMs = s.useWindow && timeOk ? s.windowMinutes * 60000 : null;
    const alerts = [];
    const covered = new Set();

    for (const ev of events) { ev.alertIds = []; ev.severity = ev.baseSeverity; }
    const add = (a) => { a.events = sortedByOrder(a.events); a.events.forEach((e) => covered.add(e)); alerts.push(a); };

    /* ---- Rules 1 & 2: repeated failures, then success ---- */
    const fails = new Map(), succ = new Map();
    for (const ev of events) {
      if (!ev.accKey) continue;
      const bucket = ev.id === 4625 ? fails : ev.id === 4624 ? succ : null;
      if (!bucket) continue;
      if (!bucket.has(ev.accKey)) bucket.set(ev.accKey, []);
      bucket.get(ev.accKey).push(ev);
    }
    for (const [key, list] of fails) {
      for (const burst of findBursts(list, s.threshold, windowMs)) {
        add(buildLogonAlert(burst, succ.get(key) || [], s, windowMs));
      }
    }

    /* ---- Password spraying: one source, many accounts ---- */
    const bySrc = new Map();
    for (const ev of events) {
      if (ev.id !== 4625 || !ev.srcIp || !ev.accKey) continue;
      if (!bySrc.has(ev.srcIp)) bySrc.set(ev.srcIp, []);
      bySrc.get(ev.srcIp).push(ev);
    }
    for (const [ip, list] of bySrc) {
      let best = [];
      for (let i = 0, k = 0; i < list.length; i++) {
        while (windowMs != null && list[i].t - list[k].t > windowMs) k++;
        const part = list.slice(k, i + 1);
        if (uniq(part.map((e) => e.accKey)).length > uniq(best.map((e) => e.accKey)).length) best = part;
      }
      const names = uniq(best.map((e) => e.account));
      if (names.length < s.threshold) continue;
      add({ rule: 6, name: 'Possible Password Spraying', severity: 'High', account: null,
        observed: 'Source ' + ip + ' failed to sign in to ' + names.length + ' different accounts: ' + names.join(', ') + '.',
        why: 'Trying a few passwords across many accounts avoids per-account lockouts.',
        benign: 'A shared server, proxy or misconfigured service can produce this.',
        steps: ['Identify the source device.', 'Check for a successful logon from the same address.'],
        events: best, score: [{ points: SCORE.repeatedFailures, label: 'many accounts failed from one source' }],
        extra: [['Accounts targeted', String(names.length)]] });
    }
    for (const ev of events) {
      if ([4740, 4724, 4698, 4719].indexOf(ev.id) === -1) continue;
      const i = EVENT_INFO[ev.id];
      add({ rule: 7, name: i.name, severity: i.severity, account: ev.account || null, observed: i.plain,
        why: i.why, benign: i.benign, steps: i.steps, events: [ev],
        score: [{ points: ev.id === 4719 ? 40 : 15, label: i.name + ' (' + ev.id + ')' }], extra: [] });
    }

    /* ---- Rule 3: account created, then privileges added ---- */
    const bySid = new Map(), byName = new Map();
    const records = [];
    const findRec = (ev) => (ev.sid && bySid.get(ev.sid)) || (ev.accKey && byName.get(ev.accKey)) || null;
    for (const ev of events) {
      if (ev.id === 4720) {
        const rec = { create: ev, adds: [] };
        records.push(rec);
        if (ev.sid) bySid.set(ev.sid, rec);
        if (ev.accKey) byName.set(ev.accKey, rec);
      } else if (ev.id === 4728 || ev.id === 4732) {
        const rec = findRec(ev);
        if (rec) rec.adds.push(ev);
      }
    }
    for (const rec of records) {
      if (!rec.adds.length) continue;
      const c = rec.create;
      const acct = c.account || rec.adds[0].account || 'unknown account';
      const priv = rec.adds.filter((e) => e.privileged);
      const groups = uniq(rec.adds.map((e) => e.group || 'unknown group'));
      const score = [
        { points: SCORE.accountCreated, label: 'new account created (4720)' },
        { points: SCORE.createThenGroup, label: 'group membership added after the account was created' }
      ];
      score.push(priv.length
        ? { points: SCORE.privilegedGroup, label: 'added to a privileged-looking group (' + uniq(priv.map((e) => e.group)).join(', ') + ')' }
        : { points: SCORE.groupChange, label: 'group membership change (' + groups.join(', ') + ')' });
      const gap = (c.t != null && rec.adds[0].t != null) ? rec.adds[0].t - c.t : null;
      let observed = 'Account ' + quote(acct) + ' was created (4720)' + (c.actor ? ' by ' + quote(c.actor) : '') + ' and then added to ' + groups.map(quote).join(', ') +
        ' (' + uniq(rec.adds.map((e) => e.id)).join(', ') + ')' + (rec.adds[0].actor ? ' by ' + quote(rec.adds[0].actor) : '') + '.';
      if (gap != null && gap >= 0) observed += ' The first group change came ' + formatDuration(gap) + ' after creation.';
      const sequence = [{ ev: c, text: '4720 — Account created' }].concat(rec.adds.map((e) => ({
        ev: e, text: e.id + ' — Added to ' + (e.id === 4732 ? 'local' : 'global') + ' group ' + (e.group || '(unknown)')
      })));
      add({
        rule: 3, name: 'New Account Granted Privileges',
        severity: priv.length ? 'High' : 'Medium',
        account: acct, observed,
        why: 'Creating an account and quickly granting it elevated privileges can be legitimate administration, but it may also indicate persistence or privilege escalation.' +
          (priv.length ? '' : ' Severity is Medium because the group does not look privileged by name; check what access it grants.'),
        benign: 'An administrator setting up a new admin or service account as part of planned work.',
        steps: [
          'Confirm whether the account creation was authorised.',
          'Identify the administrator responsible (see "Created by" and "Added by").',
          'Review activity performed by the new account.',
          'Check whether the account is still required.'
        ],
        events: [c].concat(rec.adds), sequence, score,
        extra: [['Created by', c.actor || '(not available)'], ['Added by', uniq(rec.adds.map((e) => e.actor)).join(', ') || '(not available)']]
      });
    }

    /* ---- Single-event findings (not already inside a correlated alert) ---- */
    const createdKeys = new Set(records.map((r) => r.create.accKey).filter(Boolean));
    for (const ev of events) {
      if (covered.has(ev)) continue;
      const info = EVENT_INFO[ev.id];
      if (ev.id === 1102) {
        add({
          rule: 4, name: 'Security Audit Log Cleared', severity: 'High', account: ev.actor || ev.account,
          observed: 'The Windows Security audit log was cleared (Event ID 1102)' + (ev.actor ? ' by ' + quote(ev.actor) : '') +
            '. Events recorded before this point are normally gone from the Security log, so look for forwarded or backed-up copies.',
          why: info.why, benign: info.benign, steps: info.steps, events: [ev],
          score: [{ points: SCORE.logCleared, label: 'security log cleared (1102)' }],
          extra: [['Cleared by', ev.actor || '(not available)']]
        });
      } else if (ev.id === 4720) {
        add({
          rule: 5, name: 'User Account Created', severity: 'Medium', account: ev.account,
          observed: 'Account ' + quote(ev.account || 'unknown') + ' was created' + (ev.actor ? ' by ' + quote(ev.actor) : '') + '. No group membership change for this account appears in the uploaded data.',
          why: info.why, benign: info.benign, steps: info.steps, events: [ev],
          score: [{ points: SCORE.accountCreated, label: 'new account created (4720)' }],
          extra: [['Created by', ev.actor || '(not available)']]
        });
      } else if (ev.id === 4726) {
        const short = ev.accKey && createdKeys.has(ev.accKey);
        const score = [{ points: SCORE.accountDeleted, label: 'account deleted (4726)' }];
        if (short) score.push({ points: SCORE.shortLivedAccount, label: 'account was also created in this dataset (short-lived account)' });
        add({
          rule: 5, name: 'User Account Deleted', severity: short ? 'Medium' : 'Low', account: ev.account,
          observed: 'Account ' + quote(ev.account || 'unknown') + ' was deleted' + (ev.actor ? ' by ' + quote(ev.actor) : '') + '.' + (short ? ' The same account was created earlier in this dataset.' : ''),
          why: info.why, benign: info.benign, steps: info.steps, events: [ev], score,
          extra: [['Deleted by', ev.actor || '(not available)']]
        });
      } else if (ev.id === 4728 || ev.id === 4732) {
        const score = [ev.privileged
          ? { points: SCORE.privilegedGroup, label: 'added to a privileged-looking group (' + ev.group + ')' }
          : { points: SCORE.groupChange, label: 'group membership change' }];
        add({
          rule: 5, name: 'Member Added to ' + (ev.id === 4732 ? 'Local' : 'Global') + ' Security Group' + (ev.privileged ? ' (Privileged-looking)' : ''),
          severity: ev.privileged ? 'High' : 'Medium', account: ev.account,
          observed: 'Account ' + quote(ev.account || 'unknown') + ' was added to the ' + (ev.id === 4732 ? 'local' : 'global') + ' group ' + quote(ev.group || 'unknown') + (ev.actor ? ' by ' + quote(ev.actor) : '') + '.' +
            (ev.privileged ? ' The group name looks privileged.' : ''),
          why: info.why, benign: info.benign, steps: info.steps, events: [ev], score,
          extra: [['Group', ev.group || '(not available)'], ['Added by', ev.actor || '(not available)']]
        });
      } else if (ev.id === 7045) {
        const risky = isRiskyServicePath(ev.service && ev.service.file);
        const score = [{ points: SCORE.serviceInstalled, label: 'new service installed (7045)' }];
        if (risky) score.push({ points: SCORE.riskyServicePath, label: 'service file is in a user-writable folder or launches a command shell' });
        add({
          rule: 5, name: 'Service Installed', severity: risky ? 'High' : 'Medium', account: null,
          observed: 'A service ' + quote((ev.service && ev.service.name) || 'unknown') + ' was installed' + (ev.service && ev.service.file ? ' running ' + quote(ev.service.file) : '') + '.' +
            (risky ? ' The file path is in a user-writable folder or launches a command shell, which is less typical for installed software.' : ''),
          why: info.why, benign: info.benign, steps: info.steps, events: [ev], score,
          extra: [['Service name', (ev.service && ev.service.name) || '(not available)'], ['Service file', (ev.service && ev.service.file) || '(not available)'], ['Service account', (ev.service && ev.service.account) || '(not available)']]
        });
      } else if (ev.id === 4104 && ev.scriptFlags && ev.scriptFlags.length) {
        add({
          rule: 5, name: 'Encoded or Obfuscated PowerShell Text', severity: 'Medium', account: ev.user && !/^n\/a$/i.test(ev.user) ? ev.user : null,
          observed: 'A PowerShell script block (Event ID 4104) ' + ev.scriptFlags.join('; ') + '.',
          why: 'PowerShell script block logging can provide valuable visibility into commands and scripts executed on the endpoint. Encoded or heavily obfuscated text is harder to read and is sometimes used to hide what a script does. PowerShell itself is normal, and many legitimate tools also encode commands, so this is a prompt to read the script, not a verdict.',
          benign: 'Management and deployment tools, installers and some administrator scripts legitimately use encoded commands.',
          steps: ['Decode and read the script in a safe, isolated way.', 'Identify the user and the parent process (look for 4688 events).', 'Work out where the script came from (scheduled task, software, user).', 'Review activity shortly before and after.'],
          events: [ev], score: [{ points: SCORE.obfuscatedPowerShell, label: 'encoded or obfuscated PowerShell text' }]
        });
      }
    }

    /* ---- finalise alerts ---- */
    for (const a of alerts) {
      a.total = a.score.reduce((n, x) => n + x.points, 0);
      a.eventIds = uniq(a.events.map((e) => e.id));
      a.sequenceText = a.sequence ? a.sequence.map((x) => x.text).join('  →  ') : sequenceText(a.events);
      a.timeRange = rangeText(a.events);
      a.ips = uniq(a.events.map((e) => e.srcIp));
      a.workstations = uniq(a.events.map((e) => e.workstation));
      a.firstOrder = a.events[0].order;
    }
    alerts.sort((x, y) => (sevRank(y.severity) - sevRank(x.severity)) || (y.total - x.total) || (x.firstOrder - y.firstOrder));
    alerts.forEach((a, i) => {
      a.id = 'A' + (i + 1);
      for (const e of a.events) { e.alertIds.push(a.id); e.severity = maxSev(e.severity, a.severity); }
    });

    const admin = events.filter((e) => [4720, 4724, 4726, 4728, 4732, 4740, 4698, 4719, 7045, 1102].indexOf(e.id) !== -1);
    return { alerts, adminEvents: admin, settings: s, windowApplied: windowMs != null, stats: computeStats(events, alerts) };
  }

  function topN(map, n) {
    return Array.from(map.values()).sort((a, b) => b.count - a.count || String(a.label).localeCompare(String(b.label))).slice(0, n);
  }

  function computeStats(events, alerts) {
    const byId = new Map(), byAcct = new Map(), failAcct = new Map();
    const c = (id) => events.filter((e) => e.id === id).length;
    for (const e of events) {
      const k = String(e.id);
      if (!byId.has(k)) byId.set(k, { label: e.id, name: e.name, count: 0 });
      byId.get(k).count++;
      if (e.accKey) {
        if (!byAcct.has(e.accKey)) byAcct.set(e.accKey, { key: e.accKey, label: e.account, count: 0 });
        byAcct.get(e.accKey).count++;
        if (e.id === 4625) {
          if (!failAcct.has(e.accKey)) failAcct.set(e.accKey, { key: e.accKey, label: e.account, count: 0 });
          failAcct.get(e.accKey).count++;
        }
      }
    }
    const accountScore = new Map();
    const flagged = new Set();
    const bySev = { High: 0, Medium: 0, Low: 0, Informational: 0 };
    for (const a of alerts) {
      bySev[a.severity]++;
      if (sevRank(a.severity) >= sevRank('Medium')) a.events.forEach((e) => flagged.add(e));
      const key = (a.account || '').toLowerCase().trim();
      if (key) accountScore.set(key, (accountScore.get(key) || 0) + a.total);
    }
    const addScore = (list) => list.map((x) => Object.assign({}, x, { score: accountScore.get(String(x.label || '').toLowerCase().trim()) || 0 }));
    return {
      total: events.length, logonsOk: c(4624), logonsFailed: c(4625), created: c(4720),
      groupChanges: c(4728) + c(4732), privGroupChanges: events.filter((e) => (e.id === 4728 || e.id === 4732) && e.privileged).length,
      cleared: c(1102), processes: c(4688), services: c(7045), powershell: c(4104),
      flaggedEvents: flagged.size, alertsBySeverity: bySev, alertCount: alerts.length,
      topAccounts: addScore(topN(byAcct, 8)), topFailed: addScore(topN(failAcct, 8)), topIds: topN(byId, 8)
    };
  }

  /* ------------------------------------------------------------------
     6. Filters
  ------------------------------------------------------------------ */
  function eventSearchText(ev) {
    if (!ev._search) {
      ev._search = [ev.id, ev.name, ev.account, ev.actor, ev.srcIp, ev.workstation, ev.computer, ev.source, ev.group,
        ev.service && ev.service.name, ev.process && ev.process.name, ev.process && ev.process.cmd, ev.tsRaw,
        String(ev.message || '').slice(0, 3000)].filter((x) => x != null && x !== '').join(' ').toLowerCase();
    }
    return ev._search;
  }
  function eventMatches(ev, f, ignoreSeverity) {
    if (f.eventId && String(ev.id) !== String(f.eventId)) return false;
    if (f.account && ev.accKey !== f.account) return false;
    if (f.ip && ev.srcIp !== f.ip) return false;
    if (f.type && ev.category !== f.type) return false;
    if (!ignoreSeverity && f.severity && ev.severity !== f.severity) return false;
    if (f.search && eventSearchText(ev).indexOf(String(f.search).toLowerCase().trim()) === -1) return false;
    return true;
  }
  const filterEvents = (events, f) => events.filter((e) => eventMatches(e, f, false));
  function filterAlerts(alerts, f) {
    return alerts.filter((a) => (!f.severity || a.severity === f.severity) && a.events.some((e) => eventMatches(e, f, true)));
  }
  

  /* ------------------------------------------------------------------
     8. User interface
     SECURITY: every value that came from the uploaded file is put on the
     page with textContent / createTextNode through the h() helper below.
     Markup-parsing and dynamic-code APIs are never used (a test checks this).
  ------------------------------------------------------------------ */
  function h(tag, props) {
    const el = document.createElement(tag);
    if (props) {
      for (const k of Object.keys(props)) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'on') { for (const ev of Object.keys(v)) el.addEventListener(ev, v[ev]); }
        else if (k === 'width') el.style.setProperty('--w', v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (let i = 2; i < arguments.length; i++) {
      const kids = Array.isArray(arguments[i]) ? arguments[i] : [arguments[i]];
      for (const kid of kids) {
        if (kid == null || kid === false) continue;
        el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
      }
    }
    return el;
  }


  // Replace an element's contents. Accepts nodes and/or arrays of nodes (the DOM's own
  // replaceChildren() does not accept arrays, so flatten here).
  function fill(el) {
    const kids = [];
    for (let i = 1; i < arguments.length; i++) {
      const a = arguments[i];
      if (Array.isArray(a)) a.forEach((k) => { if (k != null && k !== false) kids.push(k); });
      else if (a != null && a !== false) kids.push(a);
    }
    el.replaceChildren.apply(el, kids);
  }

  const state = {
    fileName: '', parsed: null, analysis: null,
    settings: Object.assign({}, DEFAULT_SETTINGS), filters: emptyFilters(), eventLimit: 200
  };
  function emptyFilters() { return { search: '', eventId: '', account: '', severity: '', ip: '', type: '' }; }

  const MAX_BYTES = 150 * 1024 * 1024;
  let els = {};
  const $ = (id) => document.getElementById(id);

  function sevBadge(sev) { return h('span', { class: 'badge sev-' + sev.toLowerCase(), text: sev }); }
  const evLabel = (ev) => ev.id + ' — ' + ev.name;

  /* ---------- messages ---------- */
  function showStatus(msg) { els.status.textContent = msg; els.error.hidden = true; els.error.textContent = ''; }
  function showError(msg) {
    els.status.textContent = '';
    els.error.textContent = msg;
    els.error.hidden = false;
  }

  /* ---------- loading ---------- */
  let liveTimer = null;
  function stopLive() { clearInterval(liveTimer); liveTimer = null; $('live-btn').textContent = 'Watch a live file'; }
  async function toggleLive() {
    if (liveTimer) { stopLive(); showStatus('Live watching stopped.'); return; }
    if (!window.showOpenFilePicker) { showError('Live watching needs Chrome or Edge.'); return; }
    let file;
    try { [file] = await window.showOpenFilePicker(); } catch (e) { return; }
    resetData();
    let seen = 0, busy = false;
    const tick = async () => {
      if (busy) return;
      busy = true;
      try {
        const f = await file.getFile();
        if (f.lastModified !== seen) {
          const text = decodeBytes(await f.arrayBuffer());
          if (loadText(text, f.name, seen > 0)) showStatus('Live: ' + f.name + ' updated at ' + new Date().toLocaleTimeString());
          seen = f.lastModified;
        }
      } catch (e) { showStatus('Waiting for the file to finish writing…'); }
      busy = false;
    };
    liveTimer = setInterval(tick, 3000);
    $('live-btn').textContent = 'Stop watching';
    tick();
  }
  function exportFindings() {
    if (!state.analysis) return;
    const q = (v) => '"' + String(v == null ? '' : v).replace(/^[=+\-@]/, "'$&").replace(/"/g, '""') + '"';
    const rows = [['Severity', 'Finding', 'Account', 'Time', 'Details']].concat(state.analysis.alerts.map((a) => [a.severity, a.name, a.account, a.timeRange, a.observed]));
    const link = h('a', { href: URL.createObjectURL(new Blob(['\ufeff' + rows.map((r) => r.map(q).join(',')).join('\r\n')], { type: 'text/csv' })), download: 'zynspectra-loglens-findings.csv' });
    link.click();
    URL.revokeObjectURL(link.href);
  }

  function resetData() {
    state.parsed = null; state.analysis = null; state.fileName = '';
    state.filters = emptyFilters(); state.eventLimit = 200;
    els.results.hidden = true;
    for (const id of ['summary', 'warnings', 'stat-grid', 'panel-accounts', 'panel-failed', 'panel-ids', 'timeline', 'alerts-list', 'admin-summary', 'events-wrap']) $(id).replaceChildren();
    els.fileInput.value = '';
    updateWindowControls();
  }

  function loadText(text, name, quiet) {
    const kept = quiet ? Object.assign({}, state.filters) : null;
    const parsed = parseEventCsv(text);
    if (!parsed.ok) {
      resetData();
      showError('Could not analyse "' + name + '": ' + parsed.error);
      return false;
    }
    state.parsed = parsed;
    state.fileName = name;
    state.filters = emptyFilters();
    state.eventLimit = 200;
    populateFilters();
    updateWindowControls();
    runAnalysis();
    if (kept) {
      state.filters = kept;
      els.fSearch.value = kept.search; els.fEventId.value = kept.eventId; els.fAccount.value = kept.account;
      els.fSeverity.value = kept.severity; els.fIp.value = kept.ip; els.fType.value = kept.type;
      readFilters();
    }
    showStatus('Parsed ' + parsed.events.length + ' event' + (parsed.events.length === 1 ? '' : 's') + ' from ' + name + '.');
    els.results.hidden = false;
    if (quiet) { els.results.hidden = false; return true; }
    els.resultsTitle.focus();
    if (els.resultsTitle.scrollIntoView) els.resultsTitle.scrollIntoView({ block: 'start' });
    return true;
  }

  function readFileBuffer(file) {
    if (file.arrayBuffer) return file.arrayBuffer();
    return new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onload = () => resolve(fr.result);
      fr.onerror = () => reject(fr.error);
      fr.readAsArrayBuffer(file);
    });
  }

  function handleFile(file) {
    if (!file) return;
    if (liveTimer) stopLive();
    if (file.size > MAX_BYTES) { showError('That file is larger than 150 MB. Export a smaller time range or fewer Event IDs and try again.'); return; }
    if (file.size === 0) { showError('That file is empty.'); return; }
    if (/\.evtx$/i.test(file.name)) { showError('Raw .evtx files are not supported in Version 1. Export the events to CSV first (see the export steps above).'); return; }
    showStatus('Reading ' + file.name + '…');
    readFileBuffer(file).then((buf) => {
      loadText(decodeBytes(buf), file.name);
    }).catch(() => showError('The file could not be read by the browser.'));
  }

  /* ---------- settings ---------- */
  function readSettings() {
    state.settings = normalizeSettings({
      threshold: els.threshold.value, windowMinutes: els.window.value, useWindow: els.useWindow.checked
    });
  }
  function updateWindowControls() {
    const bad = state.parsed && !state.parsed.meta.timeReliable;
    els.useWindow.disabled = !!bad;
    els.window.disabled = !!bad || !els.useWindow.checked;
    els.windowNote.textContent = bad
      ? 'Time-window analysis is unavailable for this file because its timestamps could not be read reliably. Failures are counted across the whole file instead.'
      : '';
  }
  function onSettingsInput() { readSettings(); els.window.disabled = els.useWindow.disabled || !els.useWindow.checked; runAnalysis(); }
  function onSettingsChange() {
    readSettings();
    els.threshold.value = state.settings.threshold;
    els.window.value = state.settings.windowMinutes;
    runAnalysis();
  }
  function resetDefaults() {
    els.threshold.value = DEFAULT_SETTINGS.threshold;
    els.window.value = DEFAULT_SETTINGS.windowMinutes;
    els.useWindow.checked = DEFAULT_SETTINGS.useWindow;
    readSettings();
    updateWindowControls();
    runAnalysis();
  }

  function runAnalysis() {
    if (!state.parsed) return;
    state.analysis = analyze(state.parsed.events, state.settings, state.parsed.meta);
    renderAll();
  }

  /* ---------- filters ---------- */
  function setOptions(select, firstLabel, items) {
    fill(select, h('option', { value: '', text: firstLabel }));
    for (const it of items) select.appendChild(h('option', { value: it.value, text: it.label }));
  }
  function populateFilters() {
    const evs = state.parsed.events;
    const ids = new Map(), accts = new Map(), types = new Set(), ips = new Set();
    for (const e of evs) {
      ids.set(e.id, e.name);
      if (e.accKey && !accts.has(e.accKey)) accts.set(e.accKey, e.account);
      if (e.srcIp) ips.add(e.srcIp);
      types.add(e.category);
    }
    setOptions(els.fEventId, 'All Event IDs', Array.from(ids.keys()).sort((a, b) => a - b).map((id) => ({ value: String(id), label: id + ' — ' + ids.get(id) })));
    setOptions(els.fAccount, 'All accounts', Array.from(accts.entries()).sort((a, b) => a[1].localeCompare(b[1])).map(([k, v]) => ({ value: k, label: v })));
    setOptions(els.fIp, ips.size ? 'All source IPs' : 'No source IPs in this file', Array.from(ips).sort().map((ip) => ({ value: ip, label: ip })));
    els.fIp.disabled = ips.size === 0;
    setOptions(els.fType, 'All event types', Array.from(types).sort().map((t) => ({ value: t, label: t })));
    els.fSearch.value = ''; els.fSeverity.value = '';
  }
  function readFilters() {
    state.filters = {
      search: els.fSearch.value, eventId: els.fEventId.value, account: els.fAccount.value,
      severity: els.fSeverity.value, ip: els.fIp.value, type: els.fType.value
    };
    state.eventLimit = 200;
    renderFiltered();
  }
  function clearFilters() {
    els.fSearch.value = ''; els.fEventId.value = ''; els.fAccount.value = ''; els.fSeverity.value = ''; els.fIp.value = ''; els.fType.value = '';
    readFilters();
  }

  /* ---------- rendering ---------- */
  function renderAll() {
    renderSummary();
    renderWarnings();
    renderDashboard();
    renderTimeline();
    renderAdmin();
    renderFiltered();
  }

  function renderSummary() {
    const m = state.parsed.meta;
    const mapEntries = Object.keys(m.columnMap).map((k) => k + ' ← ' + m.columnMap[k]);
    let order = 'File order (no usable timestamps)';
    if (m.timeReliable) order = 'Sorted by time' + (m.directionAssumed ? ' (file direction assumed newest-first)' : '');
    const dl = h('dl', { class: 'summary-list' });
    const row = (k, v) => dl.append(h('div', null, h('dt', { text: k }), h('dd', { text: v })));
    row('Events parsed', String(m.eventsParsed));
    row('Rows skipped', String(m.rowsSkipped));
    row('Columns recognised', mapEntries.join('; ') || 'none');
    row('Event order', order);
    if (m.timeReliable) row('Date order', m.dateAmbiguous ? 'Ambiguous, your regional order assumed' : (m.dayFirst ? 'Day first' : 'Month first or ISO'));
    fill(els.summary, 
      h('div', { class: 'summary-top' },
        h('div', null,
          h('div', { class: 'summary-title' }, state.fileName),
          h('div', { class: 'ok-text', text: '✓ Parsed successfully: ' + m.eventsParsed + ' events' })),
        h('button', { type: 'button', class: 'btn btn-small', on: { click: () => { stopLive(); resetData(); showStatus('Loaded data cleared from this page.'); } }, text: 'Clear loaded data' })),
      dl);
  }

  function renderWarnings() {
    const w = state.parsed.warnings;
    if (!w.length) { fill(els.warnings, ); return; }
    fill(els.warnings, h('ul', { class: 'warn-list', 'aria-label': 'Notices about this file' }, w.map((t) => h('li', { text: t }))));
  }

  function stat(label, value, sub, cls) {
    return h('div', { class: 'stat' + (cls ? ' ' + cls : '') },
      h('dt', { text: label }),
      h('dd', { class: 'num', text: String(value) }),
      sub ? h('dd', { class: 'sub', text: sub }) : null);
  }

  function renderDashboard() {
    const s = state.analysis.stats;
    const sv = s.alertsBySeverity;
    fill(els.statGrid, 
      stat('Total events', s.total),
      stat('Successful logons (4624)', s.logonsOk, 'Context, not a problem on its own'),
      stat('Failed logons (4625)', s.logonsFailed),
      stat('Accounts created (4720)', s.created, null, s.created ? 'attn' : ''),
      stat('Privilege changes (4728/4732)', s.groupChanges, s.privGroupChanges ? s.privGroupChanges + ' to privileged-looking groups' : null, s.privGroupChanges ? 'attn-high' : ''),
      stat('Audit-log clearing (1102)', s.cleared, null, s.cleared ? 'attn-high' : ''),
      stat('Process creation (4688)', s.processes ? s.processes : 'None', s.processes ? null : 'Process auditing may be off'),
      stat('Events requiring investigation', s.flaggedEvents, s.alertCount + ' finding' + (s.alertCount === 1 ? '' : 's') + ': ' + sv.High + ' High, ' + sv.Medium + ' Medium, ' + sv.Low + ' Low', s.flaggedEvents ? 'attn' : ''));

    fill(els.panelAccounts, barPanel('Top accounts by event count', s.topAccounts, 'Account', 'Events', true));
    fill(els.panelFailed, barPanel('Top accounts with failed logins', s.topFailed, 'Account', 'Failures', true));
    fill(els.panelIds, barPanel('Most common Event IDs', s.topIds.map((x) => ({ label: x.label + ' — ' + x.name, count: x.count })), 'Event ID', 'Events', false));
  }

  function barPanel(title, rows, labelHead, countHead, withScore) {
    const wrap = h('div', null, h('h4', { text: title }));
    if (!rows.length) { wrap.append(h('p', { class: 'muted', text: 'Nothing to show for this file.' })); return wrap; }
    const max = rows[0].count || 1;
    const showScore = withScore && rows.some((r) => r.score > 0);
    const head = h('tr', null,
      h('th', { scope: 'col', text: labelHead }), h('th', { scope: 'col', class: 'num', text: countHead }),
      showScore ? h('th', { scope: 'col', class: 'num', text: 'Score' }) : null,
      h('th', { scope: 'col', text: 'Share' }));
    const body = rows.map((r) => h('tr', null,
      h('th', { scope: 'row', class: 'cell-wrap', text: String(r.label) }),
      h('td', { class: 'num', text: String(r.count) }),
      showScore ? h('td', { class: 'num', text: r.score ? String(r.score) : '—' }) : null,
      h('td', null, h('div', { class: 'bar', 'aria-hidden': 'true' }, h('span', { width: Math.max(2, Math.round(r.count / max * 100)) + '%' })))));
    wrap.append(h('table', null, h('caption', { class: 'sr-only', text: title }), h('thead', null, head), h('tbody', null, body)));
    if (showScore) wrap.append(h('p', { class: 'help', text: 'Score = educational investigation score from the findings for that account (see Findings). It is not a probability.' }));
    return wrap;
  }

  function renderTimeline() {
    const alerts = state.analysis.alerts.slice().sort((a, b) => a.firstOrder - b.firstOrder);
    const meta = state.parsed.meta;
    if (!alerts.length) { fill(els.timeline, h('p', { class: 'empty', text: 'No noteworthy activity to place on a timeline.' })); return; }
    const intro = meta.timeReliable
      ? null
      : h('p', { class: 'note', text: 'Timestamps were unavailable or unreliable, so this list follows the order of events in the file rather than real times.' });
    const shown = alerts.slice(0, 40);
    const list = h('ol', { class: 'timeline' }, shown.map((a) => {
      const first = a.events[0];
      return h('li', { class: 'tl-' + a.severity.toLowerCase() },
        h('span', { class: 'tl-time', text: meta.timeReliable && first.tsRaw ? first.tsRaw : 'Sequence #' + (first.order + 1) }),
        sevBadge(a.severity), ' ', h('strong', { text: a.name }),
        a.account ? ' — ' + a.account : '', ' ',
        h('span', { class: 'muted', text: '(' + plural(a.events.length, 'event') + ')' }));
    }));
    fill(els.timeline, intro, list, alerts.length > shown.length ? h('p', { class: 'muted', text: '+ ' + (alerts.length - shown.length) + ' more findings below.' }) : null);
  }

  function renderAdmin() {
    const evs = state.analysis.adminEvents;
    if (!evs.length) {
      fill(els.adminSummary, h('p', { class: 'empty', text: 'No account creation, account deletion, group changes, service installations or audit-log clearing events were found in this file.' }));
      return;
    }
    const count = (id) => evs.filter((e) => e.id === id).length;
    const chips = h('div', { class: 'chips' },
      [['Accounts created', count(4720)], ['Accounts deleted', count(4726)], ['Group changes', count(4728) + count(4732)], ['Services installed', count(7045)], ['Audit log cleared', count(1102)]]
        .map(([k, v]) => h('span', { class: 'chip', text: k + ': ' + v })));
    const rows = evs.map((e) => h('tr', null,
      h('td', { text: e.tsRaw || '—' }),
      h('td', { text: String(e.id) }),
      h('td', { class: 'cell-wrap', text: adminWhat(e) }),
      h('td', { class: 'cell-wrap', text: e.actor || '—' }),
      h('td', null, sevBadge(e.severity))));
    fill(els.adminSummary, 
      h('p', { text: 'These event types are shown together so you can see all the administrative and privilege activity in this dataset. They are grouped for context only: the tool does not assume that events for different accounts are connected. Where one account’s events are linked (for example an account created and then added to a group) you will see a separate correlated finding above.' }),
      chips,
      h('div', { class: 'table-scroll' }, h('table', null,
        h('caption', { class: 'sr-only', text: 'Administrative and privilege activity' }),
        h('thead', null, h('tr', null, ['Time', 'Event ID', 'What happened', 'Done by', 'Severity'].map((t) => h('th', { scope: 'col', text: t })))),
        h('tbody', null, rows))));
  }
  function adminWhat(e) {
    if (e.id === 4720) return 'Account created: ' + (e.account || 'unknown');
    if (e.id === 4726) return 'Account deleted: ' + (e.account || 'unknown');
    if (e.id === 4728 || e.id === 4732) return (e.account || 'unknown') + ' added to ' + (e.id === 4732 ? 'local' : 'global') + ' group ' + (e.group || 'unknown');
    if (e.id === 7045) return 'Service installed: ' + ((e.service && e.service.name) || 'unknown');
    if (e.id === 1102) return 'Security audit log cleared';
    return e.name;
  }

  function renderFiltered() {
    if (!state.analysis) return;
    const f = state.filters;
    const alerts = filterAlerts(state.analysis.alerts, f);
    const events = filterEvents(state.parsed.events, f);
    els.filterCount.textContent = 'Showing ' + alerts.length + ' of ' + state.analysis.alerts.length + ' findings and ' + events.length + ' of ' + state.parsed.events.length + ' events.';
    renderAlerts(alerts);
    renderEvents(events);
  }

  function renderAlerts(alerts) {
    if (!alerts.length) {
      fill(els.alertsList, h('p', { class: 'empty', text: state.analysis.alerts.length ? 'No findings match the current filters.' : 'No findings were raised for this file with the current settings. That does not prove nothing happened: it only means none of the Version 1 rules matched.' }));
      return;
    }
    fill(els.alertsList, alerts.map(alertCard));
  }

  function field(k, v) { return h('div', null, h('dt', { text: k }), h('dd', null, v)); }

  function alertCard(a) {
    const tid = 'alert-' + a.id;
    const fields = h('dl', { class: 'fields' },
      field('Severity', sevBadge(a.severity)),
      field('Event IDs', a.sequenceText),
      field('Account', a.account || 'Not available'),
      field('Time / range', a.timeRange || 'Not available'),
      field('Source IP', a.ips.length ? a.ips.join(', ') : 'Not available'),
      field('Workstation', a.workstations.length ? a.workstations.join(', ') : 'Not available'),
      (a.extra || []).map(([k, v]) => field(k, v)));
    return h('article', { class: 'alert sev-' + a.severity.toLowerCase(), 'aria-labelledby': tid },
      h('div', { class: 'alert-head' }, h('h4', { id: tid, text: a.name }), sevBadge(a.severity), h('span', { class: 'alert-id', text: a.id })),
      fields,
      h('h5', { text: 'Observed activity' }), h('p', { text: a.observed }),
      h('h5', { text: 'Why this matters' }), h('p', { text: a.why }),
      h('h5', { text: 'Possible benign explanation' }), h('p', { text: a.benign }),
      h('h5', { text: 'Suggested investigation' }), h('ol', null, a.steps.map((s) => h('li', { text: s }))),
      h('details', null,
        h('summary', { text: 'Investigation score: ' + a.total + ' (how this was calculated)' }),
        h('ul', { class: 'score-list' }, a.score.map((x) => h('li', { text: '+' + x.points + ' ' + x.label }))),
        h('p', { class: 'help', text: 'Total ' + a.total + '. This is an educational prioritisation score: it only adds up the items above. It is not a probability that anything malicious happened.' })),
      h('details', null,
        h('summary', { text: 'Related events (' + a.events.length + ')' }),
        miniTable(a.events)));
  }

  function miniTable(evs) {
    const shown = evs.slice(0, 40);
    return h('div', null,
      h('div', { class: 'table-scroll' }, h('table', null,
        h('caption', { class: 'sr-only', text: 'Events in this finding' }),
        h('thead', null, h('tr', null, ['Time', 'Event', 'Account', 'Source IP', 'Computer'].map((t) => h('th', { scope: 'col', text: t })))),
        h('tbody', null, shown.map((e) => h('tr', null,
          h('td', { text: e.tsRaw || '—' }), h('td', { class: 'cell-wrap', text: evLabel(e) }),
          h('td', { class: 'cell-wrap', text: e.account || '—' }), h('td', { text: e.srcIp || '—' }), h('td', { text: e.computer || '—' })))))),
      evs.length > shown.length ? h('p', { class: 'muted', text: '+ ' + (evs.length - shown.length) + ' more events not shown here (see All events).' }) : null);
  }

  function renderEvents(events) {
    if (!events.length) { fill(els.eventsWrap, h('p', { class: 'empty', text: 'No events match the current filters.' })); return; }
    const shown = events.slice(0, state.eventLimit);
    const rows = [];
    shown.forEach((e, i) => {
      const detailId = 'ev-detail-' + e.order;
      const btn = h('button', { type: 'button', class: 'btn btn-small', 'aria-expanded': 'false', 'aria-controls': detailId, 'aria-label': 'Details for event ' + e.id + ' at row ' + e.rowNumber, text: 'Details' });
      const detail = h('tr', { class: 'detail', id: detailId, hidden: true }, h('td', { colspan: '9' }, detailContent(e)));
      btn.addEventListener('click', () => {
        const open = btn.getAttribute('aria-expanded') === 'true';
        btn.setAttribute('aria-expanded', open ? 'false' : 'true');
        detail.hidden = open;
      });
      rows.push(h('tr', null,
        h('td', null, btn),
        h('td', { text: e.tsRaw || '—' }),
        h('td', { text: String(e.id) }),
        h('td', { class: 'cell-wrap', text: e.name }),
        h('td', { class: 'cell-wrap', text: e.account || '—' }),
        h('td', { text: e.srcIp || '—' }),
        h('td', { class: 'cell-wrap', text: e.computer || '—' }),
        h('td', null, sevBadge(e.severity)),
        h('td', { text: e.alertIds.length ? e.alertIds.join(', ') : '—' })), detail);
    });
    const table = h('table', null,
      h('caption', { class: 'sr-only', text: 'All events in the uploaded file, in chronological order' }),
      h('thead', null, h('tr', null, ['', 'Time', 'Event ID', 'Event', 'Account', 'Source IP', 'Computer', 'Severity', 'Findings'].map((t) => h('th', { scope: 'col', text: t })))),
      h('tbody', null, rows));
    const pager = h('div', { class: 'pager' },
      h('span', { class: 'muted', text: 'Showing ' + shown.length + ' of ' + events.length + ' matching events.' }),
      events.length > shown.length ? h('button', { type: 'button', class: 'btn btn-small', on: { click: () => { state.eventLimit += 300; renderFiltered(); } }, text: 'Show 300 more' }) : null);
    fill(els.eventsWrap, h('div', { class: 'table-scroll' }, table), pager);
  }

  function detailContent(e) {
    const info = EVENT_INFO[e.id];
    const dl = h('dl', { class: 'detail-grid' });
    const add = (k, v) => { if (v != null && v !== '') dl.append(h('div', null, h('dt', { text: k }), h('dd', { text: String(v) }))); };
    add('Source row in file', e.rowNumber);
    add('Level', e.level); add('Source', e.source); add('Task category', e.task);
    add('Account', e.account ? e.account + (e.accountResolved ? ' (resolved from SID)' : '') : null);
    add('Domain', e.domain); add('Done by', e.actor);
    add('Source IP', e.srcIp); add('Workstation', e.workstation);
    if (e.logonType != null) add('Logon type', e.logonType + (LOGON_TYPES[e.logonType] ? ' — ' + LOGON_TYPES[e.logonType] : ''));
    add('Group', e.group);
    if (e.process) { add('Process', e.process.name); add('Parent process', e.process.parent); add('Command line', e.process.cmd); }
    if (e.service) { add('Service', e.service.name); add('Service file', e.service.file); add('Service account', e.service.account); }
    add('User column', e.user && !/^n\/a$/i.test(e.user) ? e.user : null);
    const out = h('div', null);
    if (info) out.append(h('p', null, h('strong', { text: 'What this event means: ' }), info.plain));
    else out.append(h('p', { class: 'muted', text: 'This Event ID is not in the Version 1 reference. It is still counted and shown.' }));
    if (e.id === 4104) out.append(h('p', { class: 'muted', text: 'PowerShell script block logging can provide valuable visibility into commands and scripts executed on the endpoint.' }));
    out.append(dl);
    if (e.script) {
      out.append(h('p', null, h('strong', { text: 'Script text' + (e.scriptFlags.length ? ' (readability notes: ' + e.scriptFlags.join('; ') + ')' : '') + ':' })), h('pre', { class: 'msg', text: e.script }));
    }
    if (e.message) out.append(h('p', null, h('strong', { text: 'Original message text:' })), h('pre', { class: 'msg', text: e.message }));
    return out;
  }

  function renderReference() {
    const tbody = els.refBody;
    fill(tbody, REFERENCE_IDS.map((id) => {
      const i = EVENT_INFO[id];
      return h('tr', null, h('th', { scope: 'row', text: String(id) }), h('td', { text: i.name }), h('td', { text: i.plain }), h('td', null, sevBadge(i.severity)));
    }));
  }

  /* ---------- start-up ---------- */
  function copyPowerShell() {
    const text = $('ps-code').textContent;
    const done = (msg) => { $('copy-status').textContent = msg; };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => done('Copied.'), () => done('Copy was blocked. Select the text and copy it manually.'));
    } else done('Select the text and copy it manually.');
  }

  function init() {
    els = {
      fileInput: $('file-input'), dropzone: $('dropzone'), status: $('status'), error: $('error'),
      threshold: $('set-threshold'), window: $('set-window'), useWindow: $('set-usewindow'), windowNote: $('window-note'),
      results: $('results'), resultsTitle: $('results-title'), summary: $('summary'), warnings: $('warnings'),
      statGrid: $('stat-grid'), panelAccounts: $('panel-accounts'), panelFailed: $('panel-failed'), panelIds: $('panel-ids'),
      timeline: $('timeline'), alertsList: $('alerts-list'), adminSummary: $('admin-summary'), eventsWrap: $('events-wrap'),
      filterCount: $('filter-count'), fSearch: $('f-search'), fEventId: $('f-eventid'), fAccount: $('f-account'),
      fSeverity: $('f-severity'), fIp: $('f-ip'), fType: $('f-type'), refBody: document.querySelector('#ref-table tbody')
    };
    renderReference();

    els.fileInput.addEventListener('change', () => { handleFile(els.fileInput.files && els.fileInput.files[0]); });
    const dz = els.dropzone;
    ['dragenter', 'dragover'].forEach((t) => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.add('dragover'); }));
    ['dragleave', 'drop'].forEach((t) => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.remove('dragover'); }));
    dz.addEventListener('drop', (e) => { handleFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]); });
    // A file dropped outside the drop zone must not make the browser navigate to it.
    window.addEventListener('dragover', (e) => e.preventDefault());
    window.addEventListener('drop', (e) => e.preventDefault());
    $('live-btn').addEventListener('click', toggleLive);
    $('export-btn').addEventListener('click', exportFindings);
    $('print-btn').addEventListener('click', () => window.print());
    $('copy-ps').addEventListener('click', copyPowerShell);

    els.threshold.addEventListener('input', onSettingsInput);
    els.window.addEventListener('input', onSettingsInput);
    els.useWindow.addEventListener('change', () => { onSettingsInput(); onSettingsChange(); });
    els.threshold.addEventListener('change', onSettingsChange);
    els.window.addEventListener('change', onSettingsChange);
    $('reset-defaults').addEventListener('click', resetDefaults);

    $('filter-form').addEventListener('submit', (e) => e.preventDefault());
    els.fSearch.addEventListener('input', readFilters);
    [els.fEventId, els.fAccount, els.fSeverity, els.fIp, els.fType].forEach((s) => s.addEventListener('change', readFilters));
    $('f-reset').addEventListener('click', clearFilters);
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
  }

  root.LogLens = {
    parseEventCsv, analyze, decodeBytes, parseCSV, parseTimestamp, detectDateOrder, filterEvents, filterAlerts,
    EVENT_INFO, DEFAULT_SETTINGS, loadText, getState: () => state
  };
})(typeof window !== 'undefined' ? window : globalThis);
