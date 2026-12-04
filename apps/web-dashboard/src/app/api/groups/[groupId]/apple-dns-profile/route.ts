import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getSessionAccount } from '@/lib/auth';
import { assertGroupAccess } from '@/lib/route-helpers';

export async function GET(
  _req: Request,
  context: { params: Promise<{ groupId: string }> },
) {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { groupId } = await context.params;
  const access = await assertGroupAccess(account, groupId);
  if ('error' in access) return access.error;

  const dnsHost = process.env.DNS_DOMAIN ?? 'dns.kurowall.local';
  const dohUrl = `https://${dnsHost}/dns-query/${access.group.doh_token}`;
  const safeName = String(access.group.name).replace(/[<>&"']/g, '');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>${dohUrl}</string>
      </dict>
      <key>PayloadDisplayName</key>
      <string>KuroWall DNS (${safeName})</string>
      <key>PayloadIdentifier</key>
      <string>com.kurowall.dns.${groupId}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>${crypto.randomUUID()}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>KuroWall Encrypted DNS — ${safeName}</string>
  <key>PayloadIdentifier</key>
  <string>com.kurowall.profile.${groupId}</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${crypto.randomUUID()}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;

  return new NextResponse(xml, {
    status: 200,
    headers: {
      'Content-Type': 'application/x-apple-aspen-config',
      'Content-Disposition': `attachment; filename="kurowall-${groupId}.mobileconfig"`,
    },
  });
}
