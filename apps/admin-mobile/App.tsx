import { StatusBar } from 'expo-status-bar';
import { useState } from 'react';
import {
  Pressable,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { KuroWallAdminApi, type AdminGroupDetail } from './src/lib/api';
import { generateOfflineUnlockCode } from './src/lib/offline-codes';

const api = new KuroWallAdminApi('https://core.kurowall.local');

export default function App() {
  const [serverUrl, setServerUrl] = useState('http://10.0.2.2:4000');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [signedIn, setSignedIn] = useState(false);
  const [role, setRole] = useState<string>('');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [groups, setGroups] = useState<AdminGroupDetail['group'][]>([]);
  const [detail, setDetail] = useState<AdminGroupDetail | null>(null);
  const [stepUpTotp, setStepUpTotp] = useState('');

  // Offline Unlock Code Generator (works in Airplane mode from synced secret)
  const [offlineDeviceId, setOfflineDeviceId] = useState('');
  const [offlineSecretHex, setOfflineSecretHex] = useState('');
  const [generatedOffline, setGeneratedOffline] = useState<{ code: string; secondsRemaining: number } | null>(null);

  // Router IP refresh
  const [routerIpv4, setRouterIpv4] = useState('');

  async function handleLogin() {
    setStatusMsg(null);
    try {
      const client = new KuroWallAdminApi(serverUrl.trim());
      const res = await client.login(email.trim(), password, totpCode.trim() || undefined);
      api.setToken(res.token);
      Object.assign(api, client);
      setRole(res.role);
      setSignedIn(true);
      const list = await api.listGroups();
      setGroups(list.groups);
      if (list.groups[0]) {
        setDetail(await api.getGroupDetail(list.groups[0].id));
      }
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Sign-in failed');
    }
  }

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar style="light" />
      <ScrollView contentContainerStyle={styles.scroll}>
        <Text style={styles.title}>KuroWall Admin</Text>
        <Text style={styles.subtitle}>
          {signedIn ? `Signed in (${role.toUpperCase()})` : 'Parent & Superdev Mobile Control'}
        </Text>

        {statusMsg && (
          <View style={styles.banner}>
            <Text style={styles.bannerText}>{statusMsg}</Text>
          </View>
        )}

        {!signedIn ? (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Sign In (TOTP Required)</Text>
            <TextInput
              style={styles.input}
              placeholder="KuroWall Core URL"
              placeholderTextColor="#6b7280"
              value={serverUrl}
              onChangeText={setServerUrl}
            />
            <TextInput
              style={styles.input}
              placeholder="Email"
              placeholderTextColor="#6b7280"
              autoCapitalize="none"
              value={email}
              onChangeText={setEmail}
            />
            <TextInput
              style={styles.input}
              placeholder="Password"
              placeholderTextColor="#6b7280"
              secureTextEntry
              value={password}
              onChangeText={setPassword}
            />
            <TextInput
              style={styles.input}
              placeholder="6-digit Authenticator Code"
              placeholderTextColor="#6b7280"
              keyboardType="number-pad"
              value={totpCode}
              onChangeText={setTotpCode}
            />
            <Pressable style={styles.button} onPress={handleLogin}>
              <Text style={styles.buttonText}>Sign In</Text>
            </Pressable>
          </View>
        ) : (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Groups &amp; 1-Tap Modes</Text>
              <TextInput
                style={styles.input}
                placeholder="Step-up 6-digit TOTP (required for unlocks)"
                placeholderTextColor="#6b7280"
                keyboardType="number-pad"
                value={stepUpTotp}
                onChangeText={setStepUpTotp}
              />
              {groups.map((g) => (
                <Pressable
                  key={g.id}
                  style={styles.listRow}
                  onPress={async () => setDetail(await api.getGroupDetail(g.id))}
                >
                  <Text style={styles.rowText}>{g.name} · {g.activeMode}</Text>
                </Pressable>
              ))}
              {detail && (
                <View style={styles.modeRow}>
                  {(['normal', 'study_work_only', 'bedtime_lockdown'] as const).map((m) => (
                    <Pressable
                      key={m}
                      style={[styles.modeBtn, detail.group.activeMode === m && styles.modeBtnActive]}
                      onPress={async () => {
                        try {
                          await api.switchMode(detail.group.id, m, stepUpTotp || undefined);
                          setDetail(await api.getGroupDetail(detail.group.id));
                          setStatusMsg(`Mode switched to ${m}`);
                        } catch (err) {
                          setStatusMsg(err instanceof Error ? err.message : 'Mode switch failed');
                        }
                      }}
                    >
                      <Text style={styles.buttonText}>{m}</Text>
                    </Pressable>
                  ))}
                </View>
              )}
            </View>

            {detail && detail.unlockRequests.length > 0 && (
              <View style={styles.card}>
                <Text style={styles.cardTitle}>Ask-for-Access Requests</Text>
                {detail.unlockRequests.map((u) => (
                  <View key={u.id} style={styles.listRow}>
                    <Text style={styles.rowText}>{u.target} ({u.status})</Text>
                    {u.status === 'pending' && (
                      <Pressable
                        style={styles.button}
                        onPress={async () => {
                          try {
                            await api.resolveUnlock(u.id, 'approved', 30, stepUpTotp || undefined);
                            setDetail(await api.getGroupDetail(detail.group.id));
                            setStatusMsg('Approved 30m unlock');
                          } catch (err) {
                            setStatusMsg(err instanceof Error ? err.message : 'Approval failed');
                          }
                        }}
                      >
                        <Text style={styles.buttonText}>Approve 30m (TOTP)</Text>
                      </Pressable>
                    )}
                  </View>
                ))}
              </View>
            )}

            {detail && detail.routers.length > 0 && (
              <View style={styles.card}>
                <Text style={styles.cardTitle}>Router Wi-Fi Heartbeat (MTN / Swift / D-Link)</Text>
                <TextInput
                  style={styles.input}
                  placeholder="Current Public IPv4"
                  placeholderTextColor="#6b7280"
                  value={routerIpv4}
                  onChangeText={setRouterIpv4}
                />
                {detail.routers.map((r) => (
                  <Pressable
                    key={r.id}
                    style={styles.button}
                    onPress={async () => {
                      try {
                        const res = await api.refreshRouterIp(detail.group.id, r.id, routerIpv4.trim());
                        setStatusMsg(
                          res.cgnatCollisionWarning
                            ? res.recommendation ?? 'CGNAT collision detected!'
                            : `Updated ${r.label}`,
                        );
                      } catch (err) {
                        setStatusMsg(err instanceof Error ? err.message : 'Heartbeat failed');
                      }
                    }}
                  >
                    <Text style={styles.buttonText}>Refresh {r.label} IP</Text>
                  </Pressable>
                ))}
              </View>
            )}
          </>
        )}

        <View style={styles.card}>
          <Text style={styles.cardTitle}>Offline Unlock Code Generator</Text>
          <Text style={styles.subtitle}>
            Works without internet using the synced device secret.
          </Text>
          <TextInput
            style={styles.input}
            placeholder="Device UUID"
            placeholderTextColor="#6b7280"
            value={offlineDeviceId}
            onChangeText={setOfflineDeviceId}
          />
          <TextInput
            style={styles.input}
            placeholder="Synced Device Secret (Hex)"
            placeholderTextColor="#6b7280"
            value={offlineSecretHex}
            onChangeText={setOfflineSecretHex}
          />
          <Pressable
            style={styles.button}
            onPress={() => {
              if (!offlineDeviceId || !offlineSecretHex) return;
              setGeneratedOffline(
                generateOfflineUnlockCode(offlineSecretHex.trim(), offlineDeviceId.trim()),
              );
            }}
          >
            <Text style={styles.buttonText}>Generate 8-Digit Code</Text>
          </Pressable>
          {generatedOffline && (
            <Text style={styles.codeDisplay}>
              {generatedOffline.code} ({generatedOffline.secondsRemaining}s left)
            </Text>
          )}
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: '#090b10' },
  scroll: { padding: 18, gap: 14 },
  title: { color: '#f3f5fa', fontSize: 24, fontWeight: '700' },
  subtitle: { color: '#98a2b3', fontSize: 13, marginBottom: 8 },
  card: {
    backgroundColor: '#121622',
    borderColor: '#232a3d',
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 10,
  },
  cardTitle: { color: '#f3f5fa', fontSize: 16, fontWeight: '600' },
  input: {
    backgroundColor: '#161c2c',
    borderColor: '#232a3d',
    borderWidth: 1,
    borderRadius: 8,
    color: '#f3f5fa',
    padding: 10,
    fontSize: 14,
  },
  button: {
    backgroundColor: '#6366f1',
    borderRadius: 8,
    paddingVertical: 10,
    paddingHorizontal: 14,
    alignItems: 'center',
  },
  buttonText: { color: '#fff', fontWeight: '600', fontSize: 13 },
  listRow: {
    backgroundColor: '#161c2c',
    borderRadius: 8,
    padding: 10,
    gap: 6,
  },
  rowText: { color: '#f3f5fa', fontSize: 13 },
  modeRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  modeBtn: { backgroundColor: '#1e263b', padding: 8, borderRadius: 8 },
  modeBtnActive: { backgroundColor: '#6366f1' },
  banner: {
    backgroundColor: '#1b2234',
    borderColor: '#6366f1',
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
  },
  bannerText: { color: '#e0e7ff', fontSize: 13 },
  codeDisplay: {
    color: '#86efac',
    fontSize: 22,
    fontWeight: '700',
    letterSpacing: 2,
    textAlign: 'center',
    marginTop: 6,
  },
});
