<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/14-utilisateurs-et-permissions.md)

← Previous: [13. My account and my space](13-account-and-space.md) · Next: [15. Instance settings](15-instance-settings.md) →
<!-- nav:end -->

# 14. Users and permissions

*Link2NAS user guide — covers version v3.7.0-beta.11*

This part is reserved for the **Super admin**, in **Admin**, **Users** section. It does not exist in single-user mode.

## Rights

| Right | Effect |
|---|---|
| User | Manages their jobs, providers, destinations, notifications, keys and account |
| **Super admin** | Everything, plus the administration of the instance and the system status |
| **Local space** | Allows the “server storage” destination and the **My Space** page |

The local space is granted to nobody by default, not even to the first administrator.

## The list of accounts

Filter by state (**Active**, **Disabled**, **Super admin**, **Unverified**, **Expired**) or search by address or name.

<img src="../images/en/14-users-and-permissions/01-users.webp" alt="List of users: filters, search, accounts with their role, state and their Edit and Actions buttons" width="853">

## Create an account

1. Click **Create user**.
2. Choose how the password will be set:
   - **Invitation link**: the person chooses their own password;
   - **Set password now**: you set it, and can tick **Force password change at next login**.
3. Fill in the address (**Email**), the **Display name** and the **Language**.
4. If needed, limit the period with **Valid from** and **Account expires**, and tick **Super admin**, **Mark email verified** or **Can use local space**.
5. Confirm.

<img src="../images/en/14-users-and-permissions/02-create-user.webp" alt="Form to create a user: choice between invitation link and immediate password, address, name, language, validity dates and rights" width="760">

Without e-mail sending set up, the invitation link is shown after the creation: copy it and give it through a safe channel.

## Change an account

**Edit** changes the rights, the dates and the **Active** state. **Reset Password** sets a temporary password, to be changed at the next sign-in.

The **Actions** menu offers, depending on the account:

- **Disable account** or **Enable account**;
- **Mark email as verified**;
- **Copy invitation link** or **Send invitation email**;
- **Copy password reset link** or **Send password reset email**;
- **Delete user**.

<img src="../images/en/14-users-and-permissions/03-actions.webp" alt="Actions menu of an account: disable, copy or send the invitation and reset links, delete the user" width="384">

## Disable or delete?

- **Disable** blocks the sign-in and keeps the data.
- **Delete** is final: the account disappears with its jobs and settings. Files already transferred to a NAS or to the server are not erased.
- The **Actions** menu refuses to disable or delete your own account.

> ⚠️ Warning: the **Edit** window does not protect you. On your own account, unticking **Super admin** takes the administration away from you, and unticking **Active** closes your access. If no other super admin is left, nobody can restore it from the interface. Keep at least two **Super admin** accounts, or do not change these two boxes on yours.

<!-- nav:start -->
[Contents](README.md) · [Version française](../fr/14-utilisateurs-et-permissions.md)

← Previous: [13. My account and my space](13-account-and-space.md) · Next: [15. Instance settings](15-instance-settings.md) →
<!-- nav:end -->
