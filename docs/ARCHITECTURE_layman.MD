# KuroWall — Plain-English Guide (How It All Works)

Imagine you want to keep a family's phones, laptops, and home Wi-Fi safe—without constantly hovering over anyone's shoulder. **KuroWall** works like a **smart digital security guard** that protects both the home Wi-Fi router and every individual phone or computer, controlled from one parent/admin app.

---

## 1. The Big Idea: Blocking the "Hidden Doors"
Have you ever noticed how some apps (like a chat app or a browser) still open, **but the games, videos, or feeds inside them just refuse to load**?

Every app talks to secret web addresses behind the scenes to fetch games, videos, and ads. KuroWall can do two things:
1. **Block the hidden web addresses** using **KuroDNS** and **KuroPacks** (so the app itself might open, but the distracting game or feed inside it cannot load).
2. **Lock the whole app or set daily time limits** directly on the phone or computer using **KuroGuard**.

---

## 2. The Three Roles (Who Controls What?)

Think of it like an apartment building with different keys:

* **Superdev (The Building Manager):**
  * Can see all registered families and workgroups on **KuroWall Cloud** (website) or **KuroWall Admin** (mobile app).
  * Keeps the master list of "hidden game/video web addresses" (**KuroPacks**) up to date so parents don't have to guess technical links.
  * Can step in to help or place an unbreakable "Hard Lock" on any group if needed (and every action is recorded in a history log).
* **Group Admin (Parents / Team Leaders):**
  * Uses **KuroWall Admin** (mobile app) or **KuroWall Cloud** (website) to control their family or team.
  * Sets rules, checks which apps are installed on a child's device, approves extra screen time, and links the home router.
* **Members / Kids (The Protected Devices):**
  * Have a quiet helper app (**KuroGuard** — `KuroGuard.apk` on Android, `kuroguard.exe` on Windows) running in the background. It obeys the rules even if the device goes offline.

---

## 3. How a New Device Joins ("Add to family")
1. The Parent opens **KuroWall Admin** and generates a special **"Add to family" invite link or QR code**.
2. They open that link on the child's phone or Windows PC.
3. The device installs **KuroGuard** and automatically sends its details back to the family group—such as the device model, list of installed apps, and current connection status.
4. From that moment on, the Parent can control what that device can open, when it goes to sleep, and how much daily time it gets.

> **Extra Lock Option (Strict Mode):** On devices set up with Strict Mode, the child cannot uninstall the guard app or change the phone's clock to cheat bedtime rules.

---

## 4. Smart Modes, Templates & Shared Time Limits
Instead of setting rules from scratch for every device, Parents can use **Templates** (for example: *"Kid 7–11"* or *"Teen"*):
* **Normal Mode:** Blocks harmful sites, hides adult search results (SafeSearch), and enforces daily time limits.
* **Study / Work-Only Mode:** Flips the rules around—**everything** is blocked *except* approved school or work apps and websites.
* **Bedtime / Lockdown Mode:** Locks down apps and internet access during sleep hours.
* **Shared Daily Budgets:** If a child has a 1-hour daily gaming limit and plays 40 minutes on their tablet, they only have 20 minutes left when they pick up their phone.
* **"Ask for Access" Button:** If a child hits a limit or needs a blocked site for homework, they tap *"Ask Admin"*—and the Parent gets an instant notification to grant 15 or 30 extra minutes.

---

## 5. Why 2-Step Codes Are Used for Unlocking (Not Locking)
Think of a physical padlock:
* **Locking it:** Anyone with the key-holder's unlocked phone should be able to tap **"Lock Now"** in one second during an emergency or at bedtime—no extra hurdles needed.
* **Unlocking it:** Turning *off* protection, uninstalling the app, or unblocking something requires a **2-step code** from an Authenticator app (like Google Authenticator).
  * **No fingerprint/face-only unlocks:** That stops someone from using a sleeping parent's finger or face to unlock a phone.
  * **Works even without internet:** If a device is completely locked down and offline, **KuroWall Admin** can generate a special temporary **Offline Unlock Code** that works right on the child's screen.

---

## 6. How Home Routers Fit In (MTN, Swift, D-Link, etc.)
Most Wi-Fi routers from MTN, Swift, or D-Link don't let you install apps directly on the router itself. Instead, **KuroWall** works with them in two smart ways:
1. **Giving the router our "Smart Phonebook" (KuroDNS):** Every time a phone, smart TV, or iPhone on your Wi-Fi tries to look up a website, the router asks KuroDNS first. If the link is blocked, KuroDNS says *"Address doesn't exist."*
2. **Automatic Safety Check:** Some mobile internet routers (like certain MiFis) share one public internet address across many customers, or lock their settings. If KuroWall detects that your router is sharing an address with strangers or won't let you change its settings, it warns the Parent and relies on **KuroGuard** on the devices instead.

---

## 7. What About iPhones, iPads, and Macs?
Building native iPhone/Mac apps requires owning a Mac and paying Apple \$99/year. To keep the project **100% free (\$0)** in version 1:
* **Android phones/tablets and Windows PCs** get the full apps and deep device locks right away.
* **iPhones, iPads, and Macs** are still protected on the home Wi-Fi via the **Router**, plus an optional free Apple settings file (`.mobileconfig`)—and the server is already built so native iPhone/Mac apps can be added easily in the future.
