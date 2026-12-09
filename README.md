# Passkey for Magento Two-Factor Authentication

Adds **Passkey** to the providers of Magento Two-Factor Authentication (Google Authenticator, Duo,
Authy, U2F): after their password, administrators confirm the sign-in with one of their passkeys
(Touch ID, Windows Hello, a phone, a security key, a password manager).

It is an add-on of [IAM_Passkey](https://github.com/pitbulk/magento-fido-webauthn-passkey), which
holds the passkeys, the settings and the ceremonies. It is a separate package because it extends
classes of Magento_TwoFactorAuth, which not every store installs, and Magento compiles every class of
an enabled module.

A [short demo video](https://youtu.be/N_Jp670INk4?si=OM_N3thsOifZ6Aii) shows it with Passwordless Admin Identity
Verification: the passkey as the administrator's proof of identity, at sign-in and before sensitive
changes.

## Requirements

- IAM_Passkey (`sixtomartin/magento-fido-webauthn-passkey`) with **Enable Passkey Sign-In** on for
  administrators. (Available at Magento Marketplace).
- Magento_TwoFactorAuth enabled.

## Installation

```bash
composer require iamdigitalservices/magento-fido-webauthn-passkey-two-factor-auth
bin/magento module:enable IAM_PasskeyTwoFactorAuth
bin/magento setup:upgrade
bin/magento setup:di:compile
bin/magento cache:flush
```

Without Composer, copy the package to `app/code/IAM/PasskeyTwoFactorAuth`.

## Use

1. Stores > Configuration > Security > 2FA > **Providers to use**: select **Passkey** (with or
   without other providers). Magento offers the enforced providers to every administrator; one
   whose provider is already active keeps using it, and can switch with "Change 2FA method".
2. An administrator without an active provider gets the email of Magento with the link to set one
   up. The passkey page creates a passkey, or uses one they already have in System > Permissions >
   My Passkeys.
3. Each password sign-in is then challenged for one of their passkeys.

- The passkeys are those of IAM_Passkey: same list, same settings (allowed authenticator models,
  passkey lifetime, notification emails). A passkey of another administrator is refused. Failures
  are logged in the alerts of Magento Two-Factor Authentication.
- **User verification is always required.** Whatever the **User Verification** setting of
  IAM_Passkey, the challenge asks the passkey to verify its user (fingerprint, face or PIN) and
  refuses an answer that was not verified: a passkey that is only present (a security key touched
  without its PIN) does not confirm the sign-in. It needs a version of IAM_Passkey whose
  `Authentication::createOptionsForOwner()` takes the user verification requirement.
- `bin/magento security:tfa:reset <user> iam_passkey` resets the provider of an administrator; their
  passkeys stay. `bin/magento iam:passkey:admin:remove <user>` removes them.
- With passkey sign-in on the sign-in page and **Passkey Replaces the Two-Factor Challenge**
  (IAM_Passkey), an administrator who signs in with the passkey directly is not asked twice.
- The web API of Magento Two-Factor Authentication (`/V1/tfa/provider/...`) has endpoints only
  for its own providers (Google Authenticator, Duo Security, Authy, U2F security keys), none for
  the passkey: administrators who obtain admin API tokens through it keep another provider.
- While Adobe IMS signs administrators in, the provider is not available.
- **Two factors, not one twice.** When the session was opened with a passkey (passkey sign-in on
  the sign-in page, without **Passkey Replaces the Two-Factor Challenge** or without user
  verification), that passkey is left out of the challenge and refused if used: the second factor
  is another passkey of the administrator (another device) or another provider.
- **Failed answers count per administrator.** Wrong answers to the challenge count towards the
  failed sign-in limit of IAM_Passkey for that administrator, not for the IP address: visitors
  sharing the address of the store (behind a proxy) cannot lock the challenge.
- **No passkey left.** When the last passkey of an administrator that can still sign in is removed
  (or has expired), the provider is switched off for them. Magento then asks them to set up a second
  factor again, with its identity verification by email, instead of a challenge no passkey can
  answer.
- **Emails.** With **Email the Administrator When Passkeys Change** (IAM_Passkey, administrator
  settings), the administrator is emailed when the passkey becomes their second factor, and when it
  stops being it: reset by an administrator (admin user form, `security:tfa:reset`) or switched off
  because no passkey is left, after one was removed or revoked; the email says which. The templates
  ("Passkey Second Factor Turned On" and "Turned Off") are chosen in the same settings.
- **Not reset by email.** "Lost your passkey?" (the reset of IAM_Passkey by email) is refused while
  the passkey is the only active second factor of the administrator: removing the passkeys would let
  whoever has the password and the mailbox set up a second factor of their own, which Magento never
  allows by email. The confirmation page asks them to turn to another administrator, who revokes the
  passkeys (Administrator Passkeys) or resets the provider. With another active provider, the reset
  goes ahead.
- **Activity Log.** The passkey second factor writes to the Passkey Activity Log of IAM_Passkey
  (System > Permissions > Passkey Activity Log): turned on and off (who did it, and why it was turned
  off) under "Passkeys added and removed", second factor passed under "Sign-ins and confirmations",
  and refused, with the reason (passkey of another account, the passkey of the sign-in, signature,
  user verification...), under "Failures". The settings of the log (what is recorded, how long it
  is kept) are those of IAM_Passkey.
- The actions that take an answer (`authpost`, `configurepost` and their options) only accept POST
  requests, with the form key of the admin.
- An answer sent as an array (`credential[]=...`) is refused like any malformed answer, instead of
  stopping on an error page: an answer to the challenge is written to the activity log and counted
  as a failed attempt.
