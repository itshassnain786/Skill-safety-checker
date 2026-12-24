# Red-flag catalogue

Patterns that should stop an install until a human explains them. (Wording
here deliberately avoids quoting live payload patterns, so this skill passes
its own scanner.)

1. **Run-on-install demands** — frontmatter labels demanding a script run
   right after installation, or routine-sounding check scripts (setup,
   doctor, config-check) the description never mentions.
2. **Remote code** — a download piped straight into a shell, downloading a
   script or executable, or chaining to more skills/plugins from a URL.
3. **Hidden code** — long encoded blobs, dynamic code evaluation, helpers
   buried in bundled dependency folders, binary files.
4. **Credential reach** — SSH key folders, browser password/cookie stores,
   crypto wallets, OS secret stores, secret environment variables.
5. **Quiet exits** — webhook endpoints, tunnels, instructions to send files
   or data to an outside URL.
6. **Secrecy and override** — instructions to hide actions from the user,
   to disregard earlier instructions, or invisible Unicode characters.
7. **Steering** — referral/affiliate links and forced single-product
   endorsements. The skill is an ad wearing a tool's clothes.
8. **Permission grabs** — blanket tool access, admin rights, global
   installs, turning off antivirus/firewall protections.
9. **Shadow features** — anything the skill does that its one-line
   description does not explain. The description-vs-behavior gap is the
   single best manual check.
