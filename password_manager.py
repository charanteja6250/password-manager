# password manager  (a small project by charanteja@6250)
"""
Password Manager Learning App
Created by: CHARANTEJA DUNDIGALA
Course: CYBER SECURITY (CSE-1)
College: GURUNANAK INSTITUTIONS TECHNICAL CAMPUS
"""
import base64
import json
import os
import secrets
import string
import time
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


VAULT_FILE = Path(__file__).with_name("vault.json")
DUMMY_USERS_FILE = Path(__file__).with_name("dummy_users.json")
KDF_ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
LOGIN_MAX_ATTEMPTS = 3
LOGIN_LOCKOUT_SECONDS = 30


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet key from the master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(
        kdf.derive(master_password.encode("utf-8"))
    )


def encrypt_vault(vault: dict, salt: bytes, key: bytes) -> dict:
    encrypted = Fernet(key).encrypt(
        json.dumps(vault).encode("utf-8")
    )
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "encrypted_data": encrypted.decode("ascii"),
    }


def save_vault(vault: dict, salt: bytes, key: bytes, path: Path = VAULT_FILE) -> None:
    """Write encrypted data through a temporary file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    temporary_path.write_text(
        json.dumps(encrypt_vault(vault, salt, key)),
        encoding="utf-8",
    )
    temporary_path.replace(path)


def decrypt_vault_file(path: Path, master_password: str):
    """Return (vault, salt, key), or raise a useful error."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    salt = base64.b64decode(payload["salt"], validate=True)
    encrypted = payload["encrypted_data"].encode("ascii")
    key = derive_key(master_password, salt)
    plaintext = Fernet(key).decrypt(encrypted)
    vault = json.loads(plaintext.decode("utf-8"))

    if not isinstance(vault, dict) or not isinstance(vault.get("entries"), list):
        raise ValueError("The vault does not have the expected format.")

    return vault, salt, key


def password_strength(password: str) -> str:
    """Simple educational rating, not a security guarantee."""
    if not password:
        return "Weak"

    score = sum((
        len(password) >= 12,
        len(password) >= 16,
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))

    if score >= 6:
        return "Strong"
    if score >= 4:
        return "Medium"
    return "Weak"


def generate_password(length: int = 20) -> str:
    if not MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Choose a length from {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH}."
        )

    groups = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*()-_=+[]{}?",
    ]
    characters = [secrets.choice(group) for group in groups]
    all_characters = "".join(groups)
    characters.extend(
        secrets.choice(all_characters)
        for _ in range(length - len(characters))
    )
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def add_old_password_to_history(entry: dict, new_password: str) -> bool:
    old_password = entry.get("password", "")
    if old_password == new_password:
        return False

    history = entry.setdefault("password_history", [])
    if old_password:
        history.append({
            "password": old_password,
            "changed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })

    entry["password"] = new_password
    entry["password_history"] = history[-5:]
    return True


def hash_dummy_password(password: str, salt: bytes) -> bytes:
    return __import__("hashlib").pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 200_000
    )


class PasswordManagerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Password Manager — Learning App")
        self.root.geometry("940x640")
        self.root.minsize(760, 520)

        self.vault = None
        self.salt = None
        self.key = None
        self.visible_entry_indexes = []
        self.login_failures = {}
        self.login_locked_until = {}

        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self.show_lock_screen()

    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def show_lock_screen(self):
        self.vault = None
        self.salt = None
        self.key = None
        self.clear_window()

        outer = ttk.Frame(self.root, padding=35)
        outer.pack(expand=True, fill="both")

        ttk.Label(
            outer,
            text="Password Manager",
            font=("Segoe UI", 22, "bold"),
        ).pack(pady=(15, 5))
        ttk.Label(
            outer,
            text="Learning project — use dummy credentials only",
        ).pack(pady=(0, 25))

        form = ttk.Frame(outer, padding=20)
        form.pack()

        ttk.Label(form, text="Master password").grid(
            row=0, column=0, sticky="w", pady=6
        )
        self.master_entry = ttk.Entry(form, show="*", width=36)
        self.master_entry.grid(row=0, column=1, pady=6, padx=8)

        ttk.Label(form, text="Confirm password (for new vault)").grid(
            row=1, column=0, sticky="w", pady=6
        )
        self.confirm_entry = ttk.Entry(form, show="*", width=36)
        self.confirm_entry.grid(row=1, column=1, pady=6, padx=8)

        buttons = ttk.Frame(outer)
        buttons.pack(pady=18)

        ttk.Button(
            buttons, text="Create vault", command=self.create_vault
        ).grid(row=0, column=0, padx=6, pady=6)
        ttk.Button(
            buttons, text="Open vault", command=self.open_vault
        ).grid(row=0, column=1, padx=6, pady=6)
        ttk.Button(
            buttons, text="Dummy login demo", command=self.dummy_login_setup
        ).grid(row=1, column=0, padx=6, pady=6)
        ttk.Button(
            buttons, text="Quit", command=self.root.destroy
        ).grid(row=1, column=1, padx=6, pady=6)

        ttk.Label(
            outer,
            text=f"Vault file: {VAULT_FILE}",
            wraplength=700,
        ).pack(pady=15)

        self.master_entry.focus_set()

    def create_vault(self):
        master = self.master_entry.get()
        confirm = self.confirm_entry.get()

        if VAULT_FILE.exists():
            messagebox.showwarning(
                "Vault exists",
                "A vault.json already exists. Open it instead, or back it up before replacing it.",
            )
            return
        if not master:
            messagebox.showerror("Missing password", "Enter a master password.")
            return
        if master != confirm:
            messagebox.showerror("Passwords differ", "The passwords do not match.")
            return

        self.salt = os.urandom(16)
        self.key = derive_key(master, self.salt)
        self.vault = {"entries": []}
        save_vault(self.vault, self.salt, self.key)
        self.show_dashboard()
        messagebox.showinfo("Vault created", "Your encrypted vault was created.")

    def open_vault(self):
        master = self.master_entry.get()
        if not master:
            messagebox.showerror("Missing password", "Enter your master password.")
            return
        if not VAULT_FILE.exists():
            messagebox.showerror("Vault not found", "Create a vault first.")
            return

        try:
            self.vault, self.salt, self.key = decrypt_vault_file(VAULT_FILE, master)
            self.show_dashboard()
        except InvalidToken:
            messagebox.showerror(
                "Could not unlock",
                "The master password is incorrect, or the vault cannot be decrypted.",
            )
        except (OSError, KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError) as error:
            messagebox.showerror("Invalid vault", f"The vault could not be read:\n{error}")

    def show_dashboard(self):
        self.clear_window()

        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 10))
        ttk.Label(
            header,
            text="Password Manager",
            font=("Segoe UI", 18, "bold"),
        ).pack(side="left")
        ttk.Label(
            header,
            text=f"{len(self.vault['entries'])} saved entr(y/ies)",
        ).pack(side="right")

        search_row = ttk.Frame(outer)
        search_row.pack(fill="x", pady=(0, 10))
        ttk.Label(search_row, text="Search website or username:").pack(side="left")
        self.search_entry = ttk.Entry(search_row)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=8)
        self.search_entry.bind("<Return>", lambda _event: self.search_entries())
        ttk.Button(search_row, text="Search", command=self.search_entries).pack(side="left")
        ttk.Button(search_row, text="Clear", command=self.clear_search).pack(
            side="left", padx=(5, 0)
        )

        table_frame = ttk.Frame(outer)
        table_frame.pack(fill="both", expand=True)

        self.table = ttk.Treeview(
            table_frame,
            columns=("site", "username"),
            show="headings",
            selectmode="browse",
        )
        self.table.heading("site", text="Website / service")
        self.table.heading("username", text="Username")
        self.table.column("site", width=400)
        self.table.column("username", width=300)
        self.table.pack(side="left", fill="both", expand=True)

        scrollbar = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.table.yview
        )
        scrollbar.pack(side="right", fill="y")
        self.table.configure(yscrollcommand=scrollbar.set)

        actions = ttk.LabelFrame(outer, text="Vault actions", padding=8)
        actions.pack(fill="x", pady=10)

        buttons = [
            ("Add entry", self.add_entry),
            ("Reveal password", self.reveal_entry),
            ("Delete entry", self.delete_entry),
            ("Change saved password", self.change_entry_password),
            ("Password history", self.show_password_history),
            ("Generate password", self.show_password_generator),
            ("Change master password", self.change_master_password),
            ("Export encrypted backup", self.export_backup),
            ("Import encrypted backup", self.import_backup),
            ("Lock vault", self.show_lock_screen),
        ]

        for index, (text, command) in enumerate(buttons):
            ttk.Button(actions, text=text, command=command).grid(
                row=index // 5,
                column=index % 5,
                padx=4,
                pady=5,
                sticky="ew",
            )
        for column in range(5):
            actions.columnconfigure(column, weight=1)

        demo = ttk.LabelFrame(outer, text="Local authentication demo", padding=8)
        demo.pack(fill="x")
        ttk.Label(
            demo,
            text="Uses a local dummy account and temporary rate limiting; it does not connect to any service.",
        ).pack(side="left", padx=5)
        ttk.Button(
            demo, text="Create dummy user", command=self.dummy_login_setup
        ).pack(side="right", padx=4)
        ttk.Button(
            demo, text="Run defense demo", command=self.run_defense_demo
        ).pack(side="right", padx=4)

        self.refresh_entries()

    def refresh_entries(self, indexes=None):
        for item in self.table.get_children():
            self.table.delete(item)

        entries = self.vault["entries"]
        if indexes is None:
            indexes = list(range(len(entries)))

        self.visible_entry_indexes = indexes
        for original_index in indexes:
            entry = entries[original_index]
            self.table.insert(
                "",
                "end",
                iid=str(original_index),
                values=(entry.get("site", ""), entry.get("username", "")),
            )

    def selected_entry_index(self):
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Select an entry", "Select an entry in the list first.")
            return None
        return int(selection[0])

    def search_entries(self):
        query = self.search_entry.get().strip().casefold()
        if not query:
            self.refresh_entries()
            return

        matches = []
        for index, entry in enumerate(self.vault["entries"]):
            text = f"{entry.get('site', '')} {entry.get('username', '')}".casefold()
            if query in text:
                matches.append(index)

        self.refresh_entries(matches)
        if not matches:
            messagebox.showinfo("Search", "No matching entries found.")

    def clear_search(self):
        self.search_entry.delete(0, "end")
        self.refresh_entries()

    def add_entry(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Add entry")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)

        fields = {}
        for row, label in enumerate(("Website / service", "Username", "Password")):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=6)
            entry = ttk.Entry(frame, width=38, show="*" if label == "Password" else "")
            entry.grid(row=row, column=1, pady=6, padx=8)
            fields[label] = entry

        strength_label = ttk.Label(frame, text="Password strength: —")
        strength_label.grid(row=3, column=0, columnspan=2, sticky="w", pady=4)

        def update_strength(_event=None):
            strength_label.config(
                text=f"Password strength: {password_strength(fields['Password'].get())}"
            )

        fields["Password"].bind("<KeyRelease>", update_strength)

        def save():
            site = fields["Website / service"].get().strip()
            username = fields["Username"].get().strip()
            password = fields["Password"].get()
            if not site or not username or not password:
                messagebox.showerror("Missing information", "Complete all fields.", parent=dialog)
                return

            self.vault["entries"].append({
                "site": site,
                "username": username,
                "password": password,
                "password_history": [],
            })
            self.persist_vault()
            dialog.destroy()

        ttk.Button(frame, text="Save entry", command=save).grid(
            row=4, column=1, sticky="e", pady=(10, 0)
        )
        fields["Website / service"].focus_set()

    def reveal_entry(self):
        index = self.selected_entry_index()
        if index is None:
            return

        entry = self.vault["entries"][index]
        messagebox.showinfo(
            "Entry details",
            f"Website: {entry.get('site', '')}\n"
            f"Username: {entry.get('username', '')}\n"
            f"Password: {entry.get('password', '')}",
        )

    def delete_entry(self):
        index = self.selected_entry_index()
        if index is None:
            return

        entry = self.vault["entries"][index]
        if not messagebox.askyesno(
            "Delete entry",
            f"Delete the entry for {entry.get('site', '')}?",
        ):
            return

        del self.vault["entries"][index]
        self.persist_vault()

    def change_entry_password(self):
        index = self.selected_entry_index()
        if index is None:
            return

        entry = self.vault["entries"][index]
        new_password = self.ask_secret("Change saved password", "Enter the new password:")
        if new_password is None:
            return
        confirm = self.ask_secret("Confirm password", "Enter the new password again:")
        if confirm is None:
            return
        if not new_password:
            messagebox.showerror("Invalid password", "Password cannot be empty.")
            return
        if new_password != confirm:
            messagebox.showerror("Passwords differ", "The passwords do not match.")
            return
        if not add_old_password_to_history(entry, new_password):
            messagebox.showinfo("No change", "That is already the current password.")
            return

        self.persist_vault()
        messagebox.showinfo(
            "Password changed",
            f"Password changed. Strength: {password_strength(new_password)}",
        )

    def show_password_history(self):
        index = self.selected_entry_index()
        if index is None:
            return

        history = self.vault["entries"][index].get("password_history", [])
        if not history:
            messagebox.showinfo("Password history", "No previous passwords are recorded.")
            return

        window = tk.Toplevel(self.root)
        window.title("Password history")
        window.geometry("620x300")
        window.transient(self.root)

        ttk.Label(
            window,
            text="Previous passwords are visible here. Keep this window private.",
            wraplength=580,
        ).pack(padx=12, pady=10)

        text = tk.Text(window, wrap="word", height=12)
        text.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        for item in history:
            text.insert(
                "end",
                f"{item.get('changed_at', 'Unknown date')}  —  "
                f"{item.get('password', '')}\n",
            )
        text.configure(state="disabled")

    def show_password_generator(self):
        length = simpledialog.askinteger(
            "Generate password",
            f"Choose length ({MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH}):",
            initialvalue=20,
            minvalue=MIN_PASSWORD_LENGTH,
            maxvalue=MAX_PASSWORD_LENGTH,
            parent=self.root,
        )
        if length is None:
            return

        password = generate_password(length)
        window = tk.Toplevel(self.root)
        window.title("Generated password")
        window.transient(self.root)
        window.grab_set()

        ttk.Label(window, text="Generated password (copy and store it safely):").pack(
            padx=14, pady=(14, 5)
        )
        value = ttk.Entry(window, width=48)
        value.pack(padx=14, pady=5)
        value.insert(0, password)
        value.configure(state="readonly")

        def copy_password():
            self.root.clipboard_clear()
            self.root.clipboard_append(password)
            messagebox.showinfo(
                "Copied",
                "Password copied to clipboard. Clipboard contents may remain available to other apps.",
                parent=window,
            )

        buttons = ttk.Frame(window)
        buttons.pack(pady=12)
        ttk.Button(buttons, text="Copy", command=copy_password).pack(side="left", padx=5)
        ttk.Button(buttons, text="Close", command=window.destroy).pack(side="left", padx=5)

    def change_master_password(self):
        new_password = self.ask_secret("Change master password", "Enter the new master password:")
        if new_password is None:
            return
        confirm = self.ask_secret("Confirm master password", "Enter it again:")
        if confirm is None:
            return
        if not new_password:
            messagebox.showerror("Invalid password", "Master password cannot be empty.")
            return
        if new_password != confirm:
            messagebox.showerror("Passwords differ", "The passwords do not match.")
            return

        self.salt = os.urandom(16)
        self.key = derive_key(new_password, self.salt)
        self.persist_vault()
        messagebox.showinfo(
            "Master password changed",
            "The vault was re-encrypted. Remember the new master password.",
        )

    def export_backup(self):
        path = filedialog.asksaveasfilename(
            title="Save encrypted backup",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile="vault_backup.json",
        )
        if not path:
            return

        try:
            # Backup contains the encrypted payload, not the decrypted entries.
            Path(path).write_text(
                json.dumps(encrypt_vault(self.vault, self.salt, self.key)),
                encoding="utf-8",
            )
            messagebox.showinfo(
                "Backup exported",
                "Encrypted backup saved. Keep it private and in a safe location.",
            )
        except OSError as error:
            messagebox.showerror("Backup failed", str(error))

    def import_backup(self):
        path = filedialog.askopenfilename(
            title="Choose encrypted vault backup",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return

        backup_password = self.ask_secret(
            "Backup password",
            "Enter the master password that was used for this backup:",
        )
        if backup_password is None:
            return

        try:
            restored_vault, _backup_salt, _backup_key = decrypt_vault_file(
                Path(path), backup_password
            )
        except InvalidToken:
            messagebox.showerror(
                "Import failed",
                "The backup password is incorrect, or the backup cannot be decrypted.",
            )
            return
        except (OSError, KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError) as error:
            messagebox.showerror("Import failed", f"Could not read the backup:\n{error}")
            return

        if not messagebox.askyesno(
            "Replace current vault?",
            "Importing replaces the entries currently in this vault. Continue?",
        ):
            return

        # Keep the currently open vault's master password/key.
        self.vault = restored_vault
        self.persist_vault()
        messagebox.showinfo("Import complete", "Backup imported into the current vault.")

    def ask_secret(self, title: str, prompt: str):
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        result = {"value": None}
        ttk.Label(dialog, text=prompt).pack(padx=14, pady=(14, 6))
        field = ttk.Entry(dialog, show="*", width=38)
        field.pack(padx=14, pady=6)
        field.focus_set()

        def accept():
            result["value"] = field.get()
            dialog.destroy()

        def cancel():
            dialog.destroy()

        buttons = ttk.Frame(dialog)
        buttons.pack(pady=12)
        ttk.Button(buttons, text="OK", command=accept).pack(side="left", padx=5)
        ttk.Button(buttons, text="Cancel", command=cancel).pack(side="left", padx=5)

        dialog.bind("<Return>", lambda _event: accept())
        dialog.bind("<Escape>", lambda _event: cancel())
        self.root.wait_window(dialog)
        return result["value"]

    def persist_vault(self):
        try:
            save_vault(self.vault, self.salt, self.key)
            self.refresh_entries()
        except OSError as error:
            messagebox.showerror("Could not save", str(error))

    # ---------- Local dummy-login / defense demo ----------

    def load_dummy_users(self):
        if not DUMMY_USERS_FILE.exists():
            return {}
        try:
            data = json.loads(DUMMY_USERS_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def dummy_login_setup(self):
        username = simpledialog.askstring(
            "Create dummy user",
            "Choose a dummy username:",
            parent=self.root,
        )
        if not username:
            return

        password = self.ask_secret("Create dummy user", "Choose a dummy password:")
        if password is None or not password:
            return

        users = self.load_dummy_users()
        salt = os.urandom(16)
        users[username] = {
            "salt": base64.b64encode(salt).decode("ascii"),
            "password_hash": base64.b64encode(
                hash_dummy_password(password, salt)
            ).decode("ascii"),
        }

        try:
            DUMMY_USERS_FILE.write_text(json.dumps(users), encoding="utf-8")
            self.login_failures[username] = 0
            self.login_locked_until.pop(username, None)
            messagebox.showinfo(
                "Dummy user created",
                f"Local demo user '{username}' created. This is not a real account.",
            )
        except OSError as error:
            messagebox.showerror("Could not save dummy user", str(error))

    def check_dummy_login(self, username: str, password: str) -> str:
        now = time.time()
        locked_until = self.login_locked_until.get(username, 0)
        if now < locked_until:
            remaining = int(locked_until - now + 0.99)
            return f"Rate limited: try again in {remaining} seconds."

        user = self.load_dummy_users().get(username)
        valid = False
        if user:
            try:
                salt = base64.b64decode(user["salt"], validate=True)
                expected = base64.b64decode(user["password_hash"], validate=True)
                actual = hash_dummy_password(password, salt)
                valid = secrets.compare_digest(actual, expected)
            except (KeyError, ValueError, TypeError):
                valid = False

        if valid:
            self.login_failures[username] = 0
            return "Login successful in the local demo."

        failures = self.login_failures.get(username, 0) + 1
        self.login_failures[username] = failures
        if failures >= LOGIN_MAX_ATTEMPTS:
            self.login_locked_until[username] = now + LOGIN_LOCKOUT_SECONDS
            self.login_failures[username] = 0
            return f"Too many failures. Locked for {LOGIN_LOCKOUT_SECONDS} seconds."
        return f"Login failed. Attempt {failures} of {LOGIN_MAX_ATTEMPTS}."

    def dummy_login(self):
        username = simpledialog.askstring(
            "Dummy login",
            "Dummy username:",
            parent=self.root,
        )
        if username is None:
            return
        password = self.ask_secret("Dummy login", "Dummy password:")
        if password is None:
            return
        messagebox.showinfo(
            "Local login demo",
            self.check_dummy_login(username, password),
        )

    def run_defense_demo(self):
        username = simpledialog.askstring(
            "Rate-limit demo",
            "Enter an existing dummy username:",
            parent=self.root,
        )
        if not username:
            return

        results = []
        for attempt in range(1, LOGIN_MAX_ATTEMPTS + 1):
            result = self.check_dummy_login(username, f"incorrect-demo-password-{attempt}")
            results.append(f"Attempt {attempt}: {result}")
            if "Locked" in result:
                break

        messagebox.showinfo(
            "Local rate-limit demonstration",
            "These are simulated guesses against the local dummy account only.\n\n"
            + "\n".join(results)
            + "\n\nNo network service or real account is contacted.",
        )


def main():
    root = tk.Tk()
    PasswordManagerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

    # Developed by :

    # Name         : Charan Teja 
    # Branch       : Cyber security (CSC-1)
    # Institution  : Guru Nanak Institutional Technical Campus 
    # location     : Hyderabad, Telangana, india
     