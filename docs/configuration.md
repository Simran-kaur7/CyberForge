# Configuration

Supply environment variables directly or use the server's --env-file option. Restart after changes.

| Variable | Default and behavior |
| --- | --- |
| CYBERFORGE_API_KEY | Empty. One credential mapped to analyst. |
| CYBERFORGE_ANALYSTS | Optional JSON object mapping distinct analyst names to unique random keys. Takes precedence over a single key. Each analyst can review and authorize responses. |
| CYBERFORGE_DB | runtime/cyberforge.sqlite3. Use a private local directory. |
| CYBERFORGE_SAMPLE | 0. Set to 1 to load bundled fixtures in a separate database. |
| CYBERFORGE_LOG_PATHS | /var/log/auth.log,/var/log/syslog,/var/log/kern.log. Comma-separated regular text files. |
| CYBERFORGE_POLL_SECONDS | 0 for manual collection. A positive integer starts periodic ingestion. |
| CYBERFORGE_AI_URL | Optional full chat-completions endpoint. Use HTTPS or loopback HTTP. |
| CYBERFORGE_AI_MODEL | Optional model name. Both model and URL enable commentary on explicit investigation. |
| CYBERFORGE_AI_KEY | Optional provider bearer credential. |
| CYBERFORGE_REAL_FIREWALL | 0 for simulation. Only the exact value 1 enables the Linux adapter. |

## Supported data

Use traditional month/day syslog timestamps or ISO timestamps followed by host and program. Yearless entries use the server's local calendar, with a previous-year adjustment around New Year. Timezone-free timestamps use server local time. Supported signals include sshd authentication, sudo denials and commands, text process indicators, and kernel or firewall SRC/DST/DPT records. High-risk indicators include temporary executable paths and port 4444. The parser is selective. Structured journal databases and raw audit epoch records require conversion to supported text first. Linux activity counts use accessible local /proc entries. No process command lines appear in the dashboard.

## Model boundary

Only aggregated counts, deterministic findings and risk level are sent to the configured provider. Raw records, addresses, usernames and the analyst query are excluded. Review the provider's data handling before opting in. Model text stays in a separate unverified field. It cannot set scores, select a target, approve a request or execute a command. The deterministic report remains available on errors.

## Firewall boundary

Simulation uses SQLite. Keep it enabled during development and testing. Real mode requires Linux and a working /usr/sbin/iptables or /usr/sbin/ip6tables with access to INPUT and the comment extension. The application never calls sudo. It checks access, checks the exact tagged rule, inserts a source DROP rule at the start of INPUT or deletes that exact rule, and checks again. UFW and direct nftables policy management are outside this adapter. Check compatibility with any existing policy manager. Do not run the web server as root or grant a shared interpreter unrestricted network administration. An operator must provision an appropriately isolated, narrowly authorized runtime before considering real mode.

Changing mode does not migrate rules. Keep the same database and mode through approval, verification and rollback. Do not enable real mode for sample data. Review the proposed IP, management access and recovery path before approval. The adapter does not protect every local or management address. Rule changes may interrupt legitimate access.
