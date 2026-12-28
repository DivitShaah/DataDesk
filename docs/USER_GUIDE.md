# User Guide

Welcome to the **DataDesk** platform. The application is organized into three sections matching your access level.

---

## 1. Public Demo (No Login Required)

1. Open the application (`http://localhost:8501` locally or your deployed Streamlit URL).
2. Stay on the **Public Demo** navigation tab.
3. Click any of the four example questions—or type your own question about `departments`, `employees`, or `customers`.
4. Click **Generate SQL** to view:
   - The formatted SQL query.
   - A plain-language explanation (**How it works**).
   - The read-only **Results** table (capped at 200 rows).
5. Expand **Sample Database Schema (3 Tables)** at the bottom to inspect the available columns.

### AI Intelligence Features (All Workspaces)
- **Multilingual Questions:** Ask in **English**, **Hindi**, **Marathi**, or **Hinglish**; explanations and AI summaries match your input language.
- **Multiple Questions in One Prompt:** Ask up to 4 independent questions together (for example, separated by `?`, newlines, or `and` / `aur`) to view each result block cleanly.
- **Clarifying Questions:** Ambiguous requests show selectable clarification options so you can pick the exact metric or interpretation with one click.
- **Aggregate-Only AI Summaries:** Every query result includes a 2-sentence plain-language summary generated strictly from aggregate statistics (never raw rows or PII).

> **Note:** The Public Demo uses an isolated 3-table sample SQLite database and applies session rate limiting (15 queries per minute).

---

## 2. User Workspace (Sign Up, Login & Connect Databases)

Switch to **User Workspace** to create an account or sign in.

### Sign Up / Login / Password Reset
- **Sign Up:** Enter your full name, email address, and a password (minimum 8 characters). Depending on your project's Supabase Auth configuration, confirm your email link before signing in.
- **Login:** Sign in with your verified email and password.
- **Reset Password:** Request a password recovery link sent to your registered email address.

### Standard User Accounts (`role = user`)
1. Open the **My Connections** tab inside **User Workspace**.
2. Enter your read-only PostgreSQL or Supabase connection details:
   - Connection Name, Provider (`postgresql` or `supabase`), Host, Port, Database Name, Read-Only Username, Password, and SSL Mode (`require`, `verify-ca`, or `verify-full`).
   - Private/local hosts (such as `localhost` or `127.0.0.1`) are blocked for security.
3. Click **Test Connection** to verify live read-only (`SELECT 1`) connectivity, or **Save & Discover Schema** to encrypt your password server-side and inspect public tables.
4. Choose which discovered tables DataDesk is allowed to query (**Permitted Tables for DataDesk**).
5. Switch to **Query Database**, pick your saved connection, type a question, and click **Generate SQL**.

### Presentation Demo Account (`role = demo`)
- An administrator-provisioned demo account loads the **23-table, 1.52M-row synthetic company Supabase dataset** directly in read-only mode (`nl2sql_app`).
- No external database credentials are shown or entered in the interface.

---

## 3. Admin Dashboard (`role = admin` only)

When signed in with a server-verified administrator account, the **Admin Dashboard** tab appears in the navigation bar:
- **Metrics:** View total users, active users, demo/admin counts, saved connections, healthy connections, and logged/blocked queries.
- **Users & Roles:** View registered accounts, assign roles (`user`, `demo`, `admin`), or activate/deactivate user accounts.
- **Auth & Admin Logs:** Inspect chronological signups, logins, failed login attempts, logouts, password resets, connection events, and admin actions.
- **Connections & Query Logs:** Monitor masked tenant database status and sanitized query telemetry across workspaces.

---

## 4. Solo BYOK, Multi-Tenant Workspaces & Department RBAC

- **Solo Accounts (`Workspace & AI`):** Solo users get **25 free platform queries** (Groq) and can also connect their own encrypted API key (**Bring Your Own Key**: OpenAI, Claude, Gemini, DeepSeek, Groq, or custom HTTPS) directly in **Workspace & AI** without creating a company. Use the hold-to-reveal eye button on the key field to peek at a newly pasted key (auto-hides after 5 seconds); saved keys stay masked server-side.
- **Multi-Tenant Company Workspaces:** Optionally **Create Company** to provision a company workspace, or **Join Existing Company** using a company code and invite code (`NL2-...`).
- **Department Roles & Permissions:** Company admins can create, edit, and delete custom department roles, grant or revoke table-level access per data source, assign or toggle team members, configure billing/agent verification, and restrict export permissions (`can_export`). Users without query access see `No access. Contact your admin.`.
- **Tenant-Isolated Query History:** Query history (`query_logs`) is scoped to the active company workspace (`tenant_id`), and server-side export endpoints (`/api/export/excel`, `/api/export/pdf`) enforce `can_export`.
