#!/usr/bin/env python3
"""KryptoGram GUI minimale (Tkinter): cifra/decifra buste NXS3 tramite la CLI (``python -m kryptogram``)."""
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

# Directory che contiene il pacchetto: cosi' ``-m kryptogram`` funziona anche da checkout non installato.
PACKAGE_PARENT = str(Path(__file__).resolve().parent.parent)


def run_encrypt(in_path, out_path, passphrase, pad, use_glyphs):
    # La scelta del file di output e' gia' confermata dal dialogo di salvataggio: --force.
    cmd = [sys.executable, "-m", "kryptogram", "encrypt", "--in", str(in_path), "--out", str(out_path),
           "--force", "--passphrase-stdin"]
    if pad:
        cmd += ["--pad", str(pad)]
    if use_glyphs:
        cmd.append("--glyphs")
    proc = subprocess.run(cmd, input=f"{passphrase}\n", text=True, capture_output=True, check=False, cwd=PACKAGE_PARENT)  # noqa: S603
    return proc.returncode == 0, proc.stderr

def run_decrypt(in_path, out_path, passphrase, use_glyphs):
    cmd = [sys.executable, "-m", "kryptogram", "decrypt", "--in", str(in_path), "--out", str(out_path),
           "--force", "--passphrase-stdin"]
    if use_glyphs:
        cmd.append("--glyphs")
    proc = subprocess.run(cmd, input=f"{passphrase}\n", text=True, capture_output=True, check=False, cwd=PACKAGE_PARENT)  # noqa: S603
    return proc.returncode == 0, proc.stderr

class App:
    def __init__(self, root):
        root.title("KryptoGram Secure Envelope")
        root.geometry("700x500")
        ttk.Label(root, text="File input:").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.in_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.in_var, width=50).grid(row=0, column=1, padx=5, pady=5)
        ttk.Button(root, text="Sfoglia...", command=self.browse_in).grid(row=0, column=2, padx=5, pady=5)

        ttk.Label(root, text="File output:").grid(row=1, column=0, sticky="w", padx=5, pady=5)
        self.out_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.out_var, width=50).grid(row=1, column=1, padx=5, pady=5)
        ttk.Button(root, text="Sfoglia...", command=self.browse_out).grid(row=1, column=2, padx=5, pady=5)

        ttk.Label(root, text="Passphrase:").grid(row=2, column=0, sticky="w", padx=5, pady=5)
        self.pass_var = tk.StringVar()
        ttk.Entry(root, textvariable=self.pass_var, show="*", width=40).grid(row=2, column=1, padx=5, pady=5)

        self.glyphs_var = tk.BooleanVar()
        ttk.Checkbutton(root, text="Usa traslitterazione a glifi KryptoGram", variable=self.glyphs_var).grid(
            row=3, column=1, sticky="w", padx=5, pady=5
        )

        ttk.Label(root, text="Padding minimo (2^n >= 256, 0=default):").grid(
            row=4, column=0, sticky="w", padx=5, pady=5
        )
        self.pad_var = tk.IntVar(value=4096)
        ttk.Entry(root, textvariable=self.pad_var, width=10).grid(row=4, column=1, sticky="w", padx=5, pady=5)

        ttk.Button(root, text="Cifra", command=self.do_encrypt).grid(row=5, column=0, padx=5, pady=10)
        ttk.Button(root, text="Decifra", command=self.do_decrypt).grid(row=5, column=1, padx=5, pady=10)

        self.log = tk.Text(root, height=12, width=80)
        self.log.grid(row=6, column=0, columnspan=3, padx=5, pady=5)

    def browse_in(self):
        p = filedialog.askopenfilename()
        if p:
            self.in_var.set(p)
    def browse_out(self):
        p = filedialog.asksaveasfilename()
        if p:
            self.out_var.set(p)

    def do_encrypt(self):
        inp, outp, pas = self.in_var.get(), self.out_var.get(), self.pass_var.get()
        pad, glyphs = self.pad_var.get(), self.glyphs_var.get()
        if not inp or not outp or not pas:
            messagebox.showerror("Errore", "Compila input, output e passphrase")
            return
        ok, err = run_encrypt(inp, outp, pas, pad, glyphs)
        self.log.insert("end", f"Encrypt: {'OK' if ok else 'FAIL'}\n{err}\n")
    def do_decrypt(self):
        inp, outp, pas, glyphs = self.in_var.get(), self.out_var.get(), self.pass_var.get(), self.glyphs_var.get()
        if not inp or not outp or not pas:
            messagebox.showerror("Errore", "Compila input, output e passphrase")
            return
        ok, err = run_decrypt(inp, outp, pas, glyphs)
        self.log.insert("end", f"Decrypt: {'OK' if ok else 'FAIL'}\n{err}\n")

def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
