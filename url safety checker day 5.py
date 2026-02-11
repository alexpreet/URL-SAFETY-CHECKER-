import customtkinter as ctk
from tkinter import messagebox
import re
from urllib.parse import urlparse
import ipaddress

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "update", "free", "bonus", "bank", "account", "confirm", "win"]
RISKY_TLDS = [".tk", ".xyz", ".zip", ".club", ".top"]

def analyze_url(url):
    score = 100
    reasons = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # HTTPS check
    if not url.startswith("https://"):
        score -= 20
        reasons.append("❌ No HTTPS")
    else:
        reasons.append("✓ HTTPS enabled")

    # Length check
    if len(url) > 75:
        score -= 15
        reasons.append("⚠ URL too long")

    # Suspicious keywords
    for word in SUSPICIOUS_KEYWORDS:
        if word in url.lower():
            score -= 10
            reasons.append(f"⚠ Keyword: '{word}'")
            break

    # IP address check
    try:
        ipaddress.ip_address(domain)
        score -= 25
        reasons.append("❌ Uses IP address")
    except ValueError:
        pass

    # Special characters
    if len(re.findall(r"[@\-_%]", url)) > 5:
        score -= 10
        reasons.append("⚠ Too many special chars")

    # Risky TLD
    for tld in RISKY_TLDS:
        if domain.endswith(tld):
            score -= 20
            reasons.append(f"❌ Risky TLD: {tld}")
            break

    if score >= 80:
        status = "SAFE"
        color = "#00CC00"
    elif score >= 50:
        status = "SUSPICIOUS"
        color = "#FFA500"
    else:
        status = "DANGEROUS"
        color = "#FF0000"

    return score, status, color, reasons


# -------------------- GUI --------------------

class URLCheckerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("URL SAFETY CHECKER")
        self.geometry("600x500")
        
        # Input
        ctk.CTkLabel(self, text="URL:", font=("Arial", 11, "bold")).pack(anchor="w", padx=20, pady=(15, 5))
        self.entry = ctk.CTkEntry(self, placeholder_text="https://example.com", height=38)
        self.entry.pack(fill="x", padx=20, pady=(0, 10))
        self.entry.bind("<Return>", lambda e: self.check_url())
        
        # Button
        ctk.CTkButton(self, text=" Analyze", command=self.check_url, height=35, font=("Arial", 11, "bold")).pack(padx=20, pady=5, fill="x")
        
        # Results
        ctk.CTkLabel(self, text="Results:", font=("Arial", 11, "bold")).pack(anchor="w", padx=20, pady=(15, 5))
        
        status_frame = ctk.CTkFrame(self)
        status_frame.pack(fill="x", padx=20, pady=5)
        status_frame.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(status_frame, text="Status:", font=("Arial", 10, "bold")).grid(row=0, column=0)
        self.status_label = ctk.CTkLabel(status_frame, text="—", font=("Arial", 13, "bold"))
        self.status_label.grid(row=0, column=1, sticky="e", padx=10)
        
        ctk.CTkLabel(status_frame, text="Score:", font=("Arial", 10, "bold")).grid(row=1, column=0, pady=(5, 0))
        self.score_label = ctk.CTkLabel(status_frame, text="—", font=("Arial", 13, "bold"))
        self.score_label.grid(row=1, column=1, sticky="e", padx=10, pady=(5, 0))
        
        # Analysis Box
        self.reasons_box = ctk.CTkTextbox(self, height=150)
        self.reasons_box.pack(fill="both", expand=True, padx=20, pady=(10, 20))
    
    def check_url(self):
        url = self.entry.get().strip()
        if not url:
            messagebox.showwarning("Error", "Enter a URL first")
            return
        
        score, status, color, reasons = analyze_url(url)
        
        self.status_label.configure(text=status, text_color=color)
        self.score_label.configure(text=f"{score}/100")
        
        self.reasons_box.delete("1.0", ctk.END)
        self.reasons_box.insert(ctk.END, "\n".join(reasons) if reasons else "✓ No risks detected")
        self.reasons_box.configure(state="disabled")


if __name__ == "__main__":
    app = URLCheckerApp()
    app.mainloop()
