import type { OperationalMode } from '@kurowall/shared';

export interface AdminGroupDetail {
  group: {
    id: string;
    name: string;
    groupType: string;
    activeMode: OperationalMode;
    superdevHardLocked: boolean;
    dohToken: string;
  };
  devices: Array<{ id: string; name: string; platform: string; enrollmentTier: string }>;
  routers: Array<{ id: string; label: string; vendorHint?: string; boundIpv4?: string; cgnatCollisionWarning: boolean }>;
  unlockRequests: Array<{ id: string; deviceId: string; target: string; reason?: string; status: string }>;
}

export class KuroWallAdminApi {
  constructor(
    private baseUrl: string,
    private token: string | null = null,
  ) {}

  setToken(token: string | null) {
    this.token = token;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
        ...(init.headers ?? {}),
      },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status}`);
    }
    return data as T;
  }

  login(email: string, password: string, totpCode?: string) {
    return this.request<{ token: string; role: 'superdev' | 'group_admin'; totpVerified: boolean }>(
      '/auth/login',
      { method: 'POST', body: JSON.stringify({ email, password, totpCode }) },
    );
  }

  listGroups() {
    return this.request<{ groups: AdminGroupDetail['group'][] }>('/groups');
  }

  getGroupDetail(groupId: string) {
    return this.request<AdminGroupDetail>(`/groups/${groupId}`);
  }

  switchMode(groupId: string, mode: OperationalMode, totpCode?: string) {
    return this.request<{ activeMode: OperationalMode }>(`/groups/${groupId}/mode`, {
      method: 'POST',
      body: JSON.stringify({ mode, totpCode }),
    });
  }

  resolveUnlock(
    requestId: string,
    decision: 'approved' | 'denied',
    grantedMinutes: number,
    totpCode?: string,
  ) {
    return this.request(`/unlock-requests/${requestId}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision, grantedMinutes, totpCode }),
    });
  }

  refreshRouterIp(groupId: string, routerId: string, ipv4: string) {
    return this.request<{ cgnatCollisionWarning: boolean; recommendation: string | null }>(
      `/groups/${groupId}/routers/${routerId}/heartbeat`,
      { method: 'POST', body: JSON.stringify({ ipv4 }) },
    );
  }
}
