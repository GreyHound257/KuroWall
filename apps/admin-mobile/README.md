# KuroWall Admin (`apps/admin-mobile`)

React Native (Expo) management app for **Group Admins** and **Superdevs**.
Distributed as a direct `.apk` (`KuroWallAdmin.apk`) in v1 (\$0 budget).

Key responsibilities:
* TOTP Authenticator login + optional biometrics
* 1-tap mode switches (Normal, Study/Work-Only, Bedtime/Lockdown)
* "Ask for Access" push approval with step-up TOTP verification
* Offline rotating Unlock Code generator (synced per-device/group secret)
* Guided MTN / Swift / D-Link router IP heartbeat & setup wizard
