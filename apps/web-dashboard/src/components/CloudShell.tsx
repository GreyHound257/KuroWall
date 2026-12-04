'use client';

import { useCallback, useEffect, useState } from 'react';

interface AccountSummary {
  id: string;
  email: string;
  role: 'superdev' | 'group_admin';
  totpEnabled: boolean;
  totpVerified: boolean;
}

interface GroupRow {
  id: string;
  name: string;
  group_type: string;
  active_mode: 'normal' | 'study_work_only' | 'bedtime_lockdown';
  superdev_hard_locked: boolean;
  doh_token: string;
  member_count?: number;
  device_count?: number;
  router_count?: number;
}

interface KuroPackRow {
  id: string;
  slug: string;
  display_name: string;
  domains: string[];
}

interface GroupDetail {
  group: GroupRow;
  members: Array<{ id: string; display_name: string; shared_quotas_json: Record<string, number> }>;
  devices: Array<{ id: string; name: string; platform: string; enrollment_tier: string; last_seen_at?: string }>;
  routers: Array<{ id: string; label: string; vendor_hint?: string; bound_ipv4?: string; cgnat_collision_warning: boolean }>;
  rules: Array<{ id: string; layer: string; rule_type: string; target: string }>;
  unlockRequests: Array<{ id: string; device_id: string; target: string; reason?: string; status: string }>;
  kuroPacks: KuroPackRow[];
  dnsEndpoints: { dohUrl: string; dotHostname: string };
}

interface AuditLogRow {
  id: number;
  action: string;
  group_id?: string | null;
  details_json: Record<string, unknown>;
  created_at: string;
}

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message || data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export default function CloudShell(props: {
  initialAccount: AccountSummary | null;
  hasSuperdev: boolean;
  dbConnected: boolean;
}) {
  const [account, setAccount] = useState<AccountSummary | null>(props.initialAccount);
  const [hasSuperdev, setHasSuperdev] = useState(props.hasSuperdev);
  const [authTab, setAuthTab] = useState<'login' | 'register' | 'bootstrap'>(
    props.hasSuperdev ? 'login' : 'bootstrap',
  );

  // Auth form states
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [setupSecret, setSetupSecret] = useState<{ secret: string; uri: string } | null>(null);

  // Feedback
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Dashboard state
  const [view, setView] = useState<'groups' | 'superdev'>('groups');
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [detail, setDetail] = useState<GroupDetail | null>(null);
  const [stepUpTotp, setStepUpTotp] = useState('');

  // Group forms
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupType, setNewGroupType] = useState<'family' | 'workgroup'>('family');
  const [newMemberName, setNewMemberName] = useState('');
  const [newQuotaTarget, setNewQuotaTarget] = useState('com.roblox.client');
  const [newQuotaMins, setNewQuotaMins] = useState('45');
  const [newRuleType, setNewRuleType] = useState('service_pack_block');
  const [newRuleTarget, setNewRuleTarget] = useState('roblox-embedded');
  const [inviteLink, setInviteLink] = useState<string | null>(null);
  const [offlineCodeResult, setOfflineCodeResult] = useState<{ deviceId: string; code: string } | null>(null);
  const [routerLabel, setRouterLabel] = useState('Home MTN Router');
  const [routerVendor, setRouterVendor] = useState('MTN');
  const [routerIp, setRouterIp] = useState('');

  // Superdev console state
  const [superGroups, setSuperGroups] = useState<GroupRow[]>([]);
  const [kuroPacks, setKuroPacks] = useState<KuroPackRow[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRow[]>([]);
  const [packSlug, setPackSlug] = useState('');
  const [packName, setPackName] = useState('');
  const [packDomains, setPackDomains] = useState('');

  const loadGroups = useCallback(async () => {
    const data = await apiJson<{ groups: GroupRow[]; kuroPacks: KuroPackRow[] }>('/api/groups');
    setGroups(data.groups);
    setKuroPacks(data.kuroPacks);
    if (data.groups.length > 0) {
      setSelectedGroupId((prev) => prev ?? data.groups[0].id);
    }
  }, []);

  const loadGroupDetail = useCallback(async (gid: string) => {
    const data = await apiJson<GroupDetail>(`/api/groups/${gid}`);
    setDetail(data);
  }, []);

  const loadSuperdev = useCallback(async () => {
    const data = await apiJson<{
      groups: GroupRow[];
      kuroPacks: KuroPackRow[];
      auditLogs: AuditLogRow[];
    }>('/api/superdev');
    setSuperGroups(data.groups);
    setKuroPacks(data.kuroPacks);
    setAuditLogs(data.auditLogs);
  }, []);

  useEffect(() => {
    if (!account) return;
    loadGroups().catch((e) => setError(e.message));
  }, [account, loadGroups]);

  useEffect(() => {
    if (account && selectedGroupId) {
      loadGroupDetail(selectedGroupId).catch((e) => setError(e.message));
    }
  }, [account, selectedGroupId, loadGroupDetail]);

  useEffect(() => {
    if (account?.role === 'superdev' && view === 'superdev') {
      loadSuperdev().catch((e) => setError(e.message));
    }
  }, [account, view, loadSuperdev]);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      if (authTab === 'bootstrap' || authTab === 'register') {
        const endpoint =
          authTab === 'bootstrap' ? '/api/auth/bootstrap-superdev' : '/api/auth/register';
        const res = await apiJson<{ totpSecretBase32: string; otpAuthUri: string }>(endpoint, {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
        setSetupSecret({ secret: res.totpSecretBase32, uri: res.otpAuthUri });
        if (authTab === 'bootstrap') setHasSuperdev(true);
        setAuthTab('login');
        setNotice(
          'Account created! Add the TOTP secret below to Google/Microsoft Authenticator, then sign in with your 6-digit code.',
        );
        return;
      }

      const res = await apiJson<AccountSummary & { accountId: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password, totpCode: totpCode || undefined }),
      });
      setAccount({
        id: res.accountId,
        email: res.email,
        role: res.role,
        totpEnabled: res.totpEnabled,
        totpVerified: res.totpVerified,
      });
      setSetupSecret(null);
      setTotpCode('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    }
  }

  async function handleLogout() {
    await apiJson('/api/auth/logout', { method: 'POST' });
    setAccount(null);
    setGroups([]);
    setDetail(null);
  }

  async function runGroupAction(payload: Record<string, unknown>, successMsg: string) {
    if (!selectedGroupId) return;
    setError(null);
    setNotice(null);
    try {
      const res = await apiJson<Record<string, unknown>>(`/api/groups/${selectedGroupId}`, {
        method: 'POST',
        body: JSON.stringify({ ...payload, totpCode: stepUpTotp || undefined }),
      });
      setNotice(successMsg);
      await loadGroupDetail(selectedGroupId);
      await loadGroups();
      return res;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed');
      return null;
    }
  }

  return (
    <main>
      <header className="topbar">
        <div className="brand">
          <img src="/kurowall-cloud.svg" alt="KuroWall" width={38} height={38} />
          <div>
            <h1>KuroWall Cloud</h1>
            <p className="subtitle">Superdev &amp; Family/Workgroup Control Plane</p>
          </div>
        </div>

        <div className="row">
          <span className={`badge ${props.dbConnected ? 'badge-ok' : 'badge-warn'}`}>
            Neon: {props.dbConnected ? 'Connected' : 'Check DATABASE_URL'}
          </span>
          {account && (
            <>
              <span className="badge">{account.role.toUpperCase()}</span>
              <span className="muted">{account.email}</span>
              {account.role === 'superdev' && (
                <button
                  type="button"
                  className={`btn-secondary ${view === 'superdev' ? 'btn-active' : ''}`}
                  onClick={() => setView(view === 'superdev' ? 'groups' : 'superdev')}
                >
                  {view === 'superdev' ? 'Group View' : 'Superdev Console'}
                </button>
              )}
              <button type="button" className="btn-secondary" onClick={handleLogout}>
                Sign Out
              </button>
            </>
          )}
        </div>
      </header>

      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-ok">{notice}</div>}

      {!account ? (
        <div className="grid-2">
          <section className="card">
            <div className="row" style={{ marginBottom: '1rem' }}>
              <button
                type="button"
                className={`btn-secondary ${authTab === 'login' ? 'btn-active' : ''}`}
                onClick={() => setAuthTab('login')}
              >
                Sign In
              </button>
              <button
                type="button"
                className={`btn-secondary ${authTab === 'register' ? 'btn-active' : ''}`}
                onClick={() => setAuthTab('register')}
              >
                Register Admin
              </button>
              {!hasSuperdev && (
                <button
                  type="button"
                  className={`btn-secondary ${authTab === 'bootstrap' ? 'btn-active' : ''}`}
                  onClick={() => setAuthTab('bootstrap')}
                >
                  Bootstrap Superdev
                </button>
              )}
            </div>

            <form className="stack" onSubmit={handleAuthSubmit}>
              <input
                type="email"
                placeholder="Email address"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
              <input
                type="password"
                placeholder="Password (min 8 chars)"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              {authTab === 'login' && (
                <input
                  type="text"
                  inputMode="numeric"
                  placeholder="6-digit Authenticator TOTP code"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                />
              )}
              <button type="submit">
                {authTab === 'login'
                  ? 'Sign In'
                  : authTab === 'bootstrap'
                    ? 'Create Initial Superdev'
                    : 'Create Group Admin'}
              </button>
            </form>
          </section>

          <section className="card">
            <h2>2-Step Security Setup</h2>
            {setupSecret ? (
              <div className="stack">
                <p className="muted">
                  Enter this secret key manually in Google Authenticator, Microsoft Authenticator,
                  or Authy:
                </p>
                <code>{setupSecret.secret}</code>
                <p className="muted">Or open OTPAuth URI:</p>
                <code>{setupSecret.uri}</code>
              </div>
            ) : (
              <p className="muted">
                Every KuroWall Superdev and Group Admin uses TOTP 2FA. Locking/tightening rules is
                1-tap; unlocking or weakening rules always requires your 6-digit TOTP code.
              </p>
            )}
          </section>
        </div>
      ) : view === 'superdev' && account.role === 'superdev' ? (
        <div className="stack">
          <div className="card">
            <div className="row" style={{ justifyContent: 'space-between', marginBottom: '0.75rem' }}>
              <h2>Superdev Console — All Groups</h2>
              <input
                style={{ maxWidth: 240 }}
                placeholder="Step-up TOTP (needed to unlock)"
                value={stepUpTotp}
                onChange={(e) => setStepUpTotp(e.target.value)}
              />
            </div>
            <div className="stack">
              {superGroups.map((g) => (
                <div key={g.id} className="list-item">
                  <div>
                    <strong>{g.name}</strong> <span className="badge">{g.group_type}</span>{' '}
                    <span className="badge">{g.active_mode}</span>
                    {g.superdev_hard_locked && <span className="badge badge-danger">HARD LOCKED</span>}
                    <div className="muted">
                      Members: {g.member_count ?? 0} · Devices: {g.device_count ?? 0} · Routers:{' '}
                      {g.router_count ?? 0}
                    </div>
                  </div>
                  <div className="row">
                    <button
                      type="button"
                      className={g.superdev_hard_locked ? 'btn-secondary' : 'btn-danger'}
                      onClick={async () => {
                        setError(null);
                        try {
                          await apiJson('/api/superdev', {
                            method: 'POST',
                            body: JSON.stringify({
                              action: 'hard_lock',
                              groupId: g.id,
                              locked: !g.superdev_hard_locked,
                              totpCode: stepUpTotp || undefined,
                            }),
                          });
                          setNotice('Hard-Lock updated.');
                          await loadSuperdev();
                        } catch (err) {
                          setError(err instanceof Error ? err.message : 'Failed');
                        }
                      }}
                    >
                      {g.superdev_hard_locked ? 'Remove Hard-Lock (TOTP)' : 'Enable Hard-Lock'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2>Global KuroPacks</h2>
              <form
                className="stack"
                style={{ marginBottom: '1rem' }}
                onSubmit={async (e) => {
                  e.preventDefault();
                  setError(null);
                  try {
                    await apiJson('/api/superdev', {
                      method: 'POST',
                      body: JSON.stringify({
                        action: 'upsert_kuropack',
                        slug: packSlug,
                        displayName: packName,
                        domains: packDomains.split(','),
                      }),
                    });
                    setPackSlug('');
                    setPackName('');
                    setPackDomains('');
                    setNotice('KuroPack saved.');
                    await loadSuperdev();
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'Failed');
                  }
                }}
              >
                <input
                  placeholder="Slug (e.g. youtube-embeds)"
                  value={packSlug}
                  onChange={(e) => setPackSlug(e.target.value)}
                  required
                />
                <input
                  placeholder="Display Name"
                  value={packName}
                  onChange={(e) => setPackName(e.target.value)}
                  required
                />
                <input
                  placeholder="Comma-separated domains (e.g. youtube.com, googlevideo.com)"
                  value={packDomains}
                  onChange={(e) => setPackDomains(e.target.value)}
                  required
                />
                <button type="submit">Save KuroPack</button>
              </form>
              <div className="stack">
                {kuroPacks.map((p) => (
                  <div key={p.id} className="list-item">
                    <div>
                      <strong>{p.slug}</strong> — {p.display_name}
                      <div className="muted">{p.domains.join(', ')}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <h2>Audit Trail</h2>
              <div className="stack">
                {auditLogs.map((log) => (
                  <div key={log.id} className="list-item">
                    <div>
                      <strong>{log.action}</strong>
                      <div className="muted">{new Date(log.created_at).toLocaleString()}</div>
                    </div>
                    <code>{JSON.stringify(log.details_json)}</code>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="stack">
          <div className="card">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <div className="row">
                <select
                  style={{ width: 240 }}
                  value={selectedGroupId ?? ''}
                  onChange={(e) => setSelectedGroupId(e.target.value)}
                >
                  {groups.length === 0 && <option value="">No groups yet</option>}
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name} ({g.group_type})
                    </option>
                  ))}
                </select>
                <input
                  style={{ width: 230 }}
                  placeholder="Step-up 6-digit TOTP (for unlocks)"
                  value={stepUpTotp}
                  onChange={(e) => setStepUpTotp(e.target.value)}
                />
              </div>

              <form
                className="row"
                onSubmit={async (e) => {
                  e.preventDefault();
                  setError(null);
                  try {
                    const res = await apiJson<{ group: GroupRow }>('/api/groups', {
                      method: 'POST',
                      body: JSON.stringify({ name: newGroupName, groupType: newGroupType }),
                    });
                    setNewGroupName('');
                    await loadGroups();
                    setSelectedGroupId(res.group.id);
                    setNotice(`Created group "${res.group.name}".`);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'Create group failed');
                  }
                }}
              >
                <input
                  style={{ width: 170 }}
                  placeholder="New group name"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  required
                />
                <select
                  style={{ width: 120 }}
                  value={newGroupType}
                  onChange={(e) => setNewGroupType(e.target.value as 'family' | 'workgroup')}
                >
                  <option value="family">Family</option>
                  <option value="workgroup">Workgroup</option>
                </select>
                <button type="submit">Create Group</button>
              </form>
            </div>
          </div>

          {detail && (
            <>
              <div className="card">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <div>
                    <h2>
                      {detail.group.name}{' '}
                      {detail.group.superdev_hard_locked && (
                        <span className="badge badge-danger">SUPERDEV HARD-LOCK</span>
                      )}
                    </h2>
                    <p className="muted">
                      Active Mode: <strong>{detail.group.active_mode}</strong>
                    </p>
                  </div>
                  <div className="row">
                    {(['normal', 'study_work_only', 'bedtime_lockdown'] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={detail.group.active_mode === m ? '' : 'btn-secondary'}
                        onClick={() => runGroupAction({ action: 'switch_mode', mode: m }, `Switched to ${m}`)}
                      >
                        {m === 'normal'
                          ? 'Normal (TOTP if unlocking)'
                          : m === 'study_work_only'
                            ? 'Study/Work-Only'
                            : 'Bedtime Lockdown'}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <h2>Members &amp; &ldquo;Add to Family&rdquo;</h2>
                  <form
                    className="row"
                    style={{ marginBottom: '0.75rem' }}
                    onSubmit={async (e) => {
                      e.preventDefault();
                      await runGroupAction(
                        {
                          action: 'create_member',
                          displayName: newMemberName,
                          sharedQuotasMinutes: newQuotaTarget
                            ? { [newQuotaTarget]: Number(newQuotaMins) || 45 }
                            : {},
                        },
                        `Added member "${newMemberName}".`,
                      );
                      setNewMemberName('');
                    }}
                  >
                    <input
                      placeholder="Child / Member name"
                      value={newMemberName}
                      onChange={(e) => setNewMemberName(e.target.value)}
                      required
                    />
                    <input
                      placeholder="Shared quota app/pack"
                      value={newQuotaTarget}
                      onChange={(e) => setNewQuotaTarget(e.target.value)}
                    />
                    <input
                      style={{ width: 100 }}
                      type="number"
                      placeholder="Mins"
                      value={newQuotaMins}
                      onChange={(e) => setNewQuotaMins(e.target.value)}
                    />
                    <button type="submit">Add Member</button>
                  </form>

                  <div className="stack" style={{ marginBottom: '0.85rem' }}>
                    {detail.members.map((m) => (
                      <div key={m.id} className="list-item">
                        <div>
                          <strong>{m.display_name}</strong>
                          <div className="muted">Quotas: {JSON.stringify(m.shared_quotas_json)}</div>
                        </div>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={async () => {
                            const res = (await runGroupAction(
                              { action: 'create_invite', memberId: m.id, enrollmentTier: 'standard' },
                              `Invite created for ${m.display_name}`,
                            )) as { deepLink?: string } | null;
                            if (res?.deepLink) setInviteLink(res.deepLink);
                          }}
                        >
                          Add-to-Family Link
                        </button>
                      </div>
                    ))}
                  </div>

                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={async () => {
                      const res = (await runGroupAction(
                        { action: 'create_invite', enrollmentTier: 'strict_mdm' },
                        'Strict MDM invite generated',
                      )) as { deepLink?: string } | null;
                      if (res?.deepLink) setInviteLink(res.deepLink);
                    }}
                  >
                    Generate Strict MDM Invite Link
                  </button>

                  {inviteLink && (
                    <div className="alert alert-ok" style={{ marginTop: '0.75rem' }}>
                      Invite Deep Link: <code>{inviteLink}</code>
                    </div>
                  )}
                </div>

                <div className="card">
                  <h2>Rules &amp; KuroPacks</h2>
                  <form
                    className="stack"
                    style={{ marginBottom: '0.75rem' }}
                    onSubmit={async (e) => {
                      e.preventDefault();
                      await runGroupAction(
                        {
                          action: 'add_rule',
                          ruleType: newRuleType,
                          target: newRuleTarget,
                        },
                        `Rule added: ${newRuleTarget}`,
                      );
                    }}
                  >
                    <select value={newRuleType} onChange={(e) => setNewRuleType(e.target.value)}>
                      <option value="service_pack_block">Block KuroPack (Behind-the-scenes links)</option>
                      <option value="domain_block">Block Custom Domain</option>
                      <option value="app_block">Block App Package/EXE</option>
                      <option value="cname_safesearch">SafeSearch CNAME</option>
                      <option value="domain_allow">Allow Domain (TOTP)</option>
                    </select>
                    <input
                      placeholder="Target (e.g. roblox-embedded, tiktok.com)"
                      value={newRuleTarget}
                      onChange={(e) => setNewRuleTarget(e.target.value)}
                      required
                    />
                    <button type="submit">Apply Rule</button>
                  </form>

                  <div className="stack">
                    {detail.rules.map((r) => (
                      <div key={r.id} className="list-item">
                        <div>
                          <strong>{r.target}</strong> <span className="badge">{r.rule_type}</span>{' '}
                          <span className="muted">{r.layer}</span>
                        </div>
                        <button
                          type="button"
                          className="btn-danger"
                          onClick={() =>
                            runGroupAction(
                              { action: 'delete_rule', ruleId: r.id },
                              `Deleted rule ${r.target}`,
                            )
                          }
                        >
                          Remove (TOTP)
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <h2>Devices &amp; Offline Unlock Codes</h2>
                  <div className="stack">
                    {detail.devices.length === 0 && (
                      <p className="muted">No devices enrolled yet. Use an Add-to-Family link above.</p>
                    )}
                    {detail.devices.map((d) => (
                      <div key={d.id} className="list-item">
                        <div>
                          <strong>{d.name}</strong> <span className="badge">{d.platform}</span>{' '}
                          <span className="badge">{d.enrollment_tier}</span>
                        </div>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={async () => {
                            const res = (await runGroupAction(
                              { action: 'offline_code', deviceId: d.id },
                              `Generated offline code for ${d.name}`,
                            )) as { offlineUnlockCode?: string } | null;
                            if (res?.offlineUnlockCode) {
                              setOfflineCodeResult({ deviceId: d.id, code: res.offlineUnlockCode });
                            }
                          }}
                        >
                          Offline Code
                        </button>
                      </div>
                    ))}
                    {offlineCodeResult && (
                      <div className="alert alert-ok">
                        8-Digit Offline Unlock Code: <code>{offlineCodeResult.code}</code> (valid 5 min)
                      </div>
                    )}
                  </div>

                  <h3 style={{ marginTop: '1rem' }}>Ask-for-Access Requests</h3>
                  <div className="stack">
                    {detail.unlockRequests.length === 0 && <p className="muted">No unlock requests.</p>}
                    {detail.unlockRequests.map((u) => (
                      <div key={u.id} className="list-item">
                        <div>
                          <strong>{u.target}</strong> <span className="badge">{u.status}</span>
                          {u.reason && <div className="muted">{u.reason}</div>}
                        </div>
                        {u.status === 'pending' && (
                          <div className="row">
                            <button
                              type="button"
                              onClick={() =>
                                runGroupAction(
                                  {
                                    action: 'resolve_unlock',
                                    requestId: u.id,
                                    decision: 'approved',
                                    grantedMinutes: 30,
                                  },
                                  'Approved 30m unlock',
                                )
                              }
                            >
                              Approve 30m (TOTP)
                            </button>
                            <button
                              type="button"
                              className="btn-secondary"
                              onClick={() =>
                                runGroupAction(
                                  { action: 'resolve_unlock', requestId: u.id, decision: 'denied' },
                                  'Denied unlock request',
                                )
                              }
                            >
                              Deny
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="card">
                  <h2>Routers &amp; Apple DNS (MTN / Swift / D-Link)</h2>
                  <p className="muted" style={{ marginBottom: '0.5rem' }}>
                    DoH Endpoint: <code>{detail.dnsEndpoints.dohUrl}</code>
                  </p>
                  <p className="muted" style={{ marginBottom: '0.75rem' }}>
                    DoT Hostname: <code>{detail.dnsEndpoints.dotHostname}</code>
                  </p>
                  <a
                    className="btn btn-secondary"
                    style={{ marginBottom: '1rem' }}
                    href={`/api/groups/${detail.group.id}/apple-dns-profile`}
                  >
                    Download iOS / macOS .mobileconfig
                  </a>

                  <form
                    className="row"
                    style={{ marginBottom: '0.75rem' }}
                    onSubmit={async (e) => {
                      e.preventDefault();
                      await runGroupAction(
                        { action: 'add_router', label: routerLabel, vendorHint: routerVendor },
                        `Registered router "${routerLabel}"`,
                      );
                    }}
                  >
                    <input
                      placeholder="Router label"
                      value={routerLabel}
                      onChange={(e) => setRouterLabel(e.target.value)}
                      required
                    />
                    <input
                      style={{ width: 110 }}
                      placeholder="Vendor"
                      value={routerVendor}
                      onChange={(e) => setRouterVendor(e.target.value)}
                    />
                    <button type="submit">Add Router</button>
                  </form>

                  <div className="row" style={{ marginBottom: '0.75rem' }}>
                    <input
                      placeholder="Public IPv4 for heartbeat test (e.g. 102.89.10.5)"
                      value={routerIp}
                      onChange={(e) => setRouterIp(e.target.value)}
                    />
                  </div>

                  <div className="stack">
                    {detail.routers.map((r) => (
                      <div key={r.id} className="list-item">
                        <div>
                          <strong>{r.label}</strong>{' '}
                          {r.vendor_hint && <span className="badge">{r.vendor_hint}</span>}
                          {r.cgnat_collision_warning && (
                            <span className="badge badge-danger">CGNAT COLLISION</span>
                          )}
                          <div className="muted">Bound IPv4: {r.bound_ipv4 ?? 'Not set'}</div>
                        </div>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() =>
                            runGroupAction(
                              { action: 'router_heartbeat', routerId: r.id, ipv4: routerIp },
                              'Router IP updated',
                            )
                          }
                        >
                          Refresh IP
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </main>
  );
}
