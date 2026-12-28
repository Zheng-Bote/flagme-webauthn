# flagme-webauthn

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Prüft Passkeys mit `webauthn-rs` und speichert nichts; alle Daten gehören `flagme-iam`.

`flagme-webauthn <einstellungen.json>` braucht `socket`, `rp_id` (Domain) und `origin` (Adresse der Weboberfläche). Einrichten und Starten: `deploy/` im Haupt-Repo.
