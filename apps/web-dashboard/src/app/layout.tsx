import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'KuroWall Cloud — Parental & Workgroup Firewall Control Plane',
  description:
    'Central management portal for KuroWall families, workgroups, KuroPacks, KuroDNS, and KuroGuard devices.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
