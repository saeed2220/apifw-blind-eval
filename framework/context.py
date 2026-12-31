"""Context Engine: analyst-provided accounts, login recipe and ownership vocabulary."""
import yaml


class ContextEngine:
    def __init__(self, cfg, client, enabled=True):
        self.cfg, self.client, self.enabled = cfg, client, enabled
        self.tokens = {}

    @classmethod
    def load(cls, path, client, enabled=True):
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f), client, enabled)

    def get(self, key, default=None):
        return self.cfg.get(key, default)

    @property
    def accounts(self):
        return self.cfg.get("accounts", []) if self.enabled else []

    def authenticate(self):
        for a in self.accounts:
            r = self.login(a["username"], a["password"])
            try:
                self.tokens[a["username"]] = r.json()[self.cfg["login"].get("token_field", "access_token")]
            except Exception:
                raise RuntimeError(f"login failed for {a['username']}: check the context file")

    def login(self, username, password):
        lg = self.cfg["login"]
        return self.client.post(lg["path"], params={lg.get("user_field", "username"): username,
                                                  lg.get("password_field", "password"): password})

    def auth_headers(self, username):
        t = self.tokens.get(username)
        return {"Authorization": f"Bearer {t}"} if t else {}

    def low_users(self):
        return [a["username"] for a in self.accounts if a["role"] != "admin"]

    def admin_user(self):
        return next((a["username"] for a in self.accounts if a["role"] == "admin"), None)

    def owners(self, obj):
        """Accounts named as owner of a JSON object (by configured owner fields)."""
        found = set()
        for a in self.accounts:
            ids = {str(a["username"]), str(a.get("uid", a["username"]))}
            if any(str(obj.get(f)) in ids for f in self.cfg.get("owner_fields", [])):
                found.add(a["username"])
        return found
