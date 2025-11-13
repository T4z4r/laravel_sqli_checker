import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import requests
import re
import threading
import time
import os
from datetime import datetime
from bs4 import BeautifulSoup

class LaravelSQLiChecker:
    def __init__(self, root):
        self.root = root
        self.root.title("Laravel Raw Query SQLi Checker")
        self.root.geometry("1000x700")
        self.root.configure(bg="#f0f0f0")

        self.setup_ui()
        self.results = []
        self.session = requests.Session()

    def setup_ui(self):
        style = ttk.Style()
        style.theme_use('clam')

        # Notebook
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)

        # === Offline Tab ===
        offline_frame = ttk.Frame(notebook)
        notebook.add(offline_frame, text="Offline Query Analysis")

        # Query Input
        ttk.Label(offline_frame, text="Paste Laravel Raw Queries (one per line):", font=("Arial", 10, "bold")).pack(anchor='w', padx=10, pady=(10,5))
        self.offline_text = scrolledtext.ScrolledText(offline_frame, height=15, font=("Consolas", 10))
        self.offline_text.pack(fill='both', expand=True, padx=10, pady=5)

        btn_frame_off = ttk.Frame(offline_frame)
        btn_frame_off.pack(pady=10)
        ttk.Button(btn_frame_off, text="Load from File", command=self.load_offline_file).pack(side='left', padx=5)
        ttk.Button(btn_frame_off, text="Analyze Queries", command=self.analyze_offline).pack(side='left', padx=5)
        ttk.Button(btn_frame_off, text="Clear", command=lambda: self.offline_text.delete(1.0, tk.END)).pack(side='left', padx=5)

        # === Online Tab ===
        online_frame = ttk.Frame(notebook)
        notebook.add(online_frame, text="Online Endpoint Testing")

        input_frame = ttk.LabelFrame(online_frame, text=" Target Configuration ")
        input_frame.pack(fill='x', padx=10, pady=10)

        # URL
        ttk.Label(input_frame, text="Target URL:").grid(row=0, column=0, sticky='w', padx=5, pady=5)
        self.url_entry = ttk.Entry(input_frame, width=80)
        self.url_entry.grid(row=0, column=1, padx=5, pady=5, sticky='w')

        # Method & Params
        ttk.Label(input_frame, text="HTTP Method:").grid(row=1, column=0, sticky='w', padx=5, pady=2)
        self.method_var = tk.StringVar(value="POST")
        ttk.Radiobutton(input_frame, text="POST", variable=self.method_var, value="POST").grid(row=1, column=1, sticky='w', padx=5)
        ttk.Radiobutton(input_frame, text="GET", variable=self.method_var, value="GET").grid(row=1, column=1, sticky='w', padx=80)

        ttk.Label(input_frame, text="Parameter Name:").grid(row=2, column=0, sticky='w', padx=5, pady=2)
        self.param_entry = ttk.Entry(input_frame, width=30)
        self.param_entry.grid(row=2, column=1, padx=5, pady=2, sticky='w')
        self.param_entry.insert(0, "search")

        # Payloads
        ttk.Label(input_frame, text="Payloads (one per line):").grid(row=3, column=0, sticky='nw', padx=5, pady=5)
        self.payload_text = scrolledtext.ScrolledText(input_frame, height=6, width=60, font=("Consolas", 9))
        self.payload_text.grid(row=3, column=1, padx=5, pady=5, sticky='w')
        default_payloads = """' OR '1'='1
' OR '1'='1' --
' OR '1'='1' /*
1' WAITFOR DELAY '0:0:5'--
1' AND (SELECT 1 FROM (SELECT SLEEP(5))x)--
1' OR IF(1=1, SLEEP(5), 0)--
"""
        self.payload_text.insert(tk.END, default_payloads.strip())

        # Test Buttons
        btn_frame_on = ttk.Frame(online_frame)
        btn_frame_on.pack(pady=10)
        self.start_btn = ttk.Button(btn_frame_on, text="Start SQLi Test", command=self.start_online_test)
        self.start_btn.pack(side='left', padx=5)
        self.stop_btn = ttk.Button(btn_frame_on, text="Stop", command=self.stop_online_test, state='disabled')
        self.stop_btn.pack(side='left', padx=5)
        ttk.Button(btn_frame_on, text="Export Results", command=self.export_results).pack(side='left', padx=5)

        self.progress = ttk.Progressbar(online_frame, mode='indeterminate')
        self.progress.pack(fill='x', padx=10, pady=5)

        # Results
        result_frame = ttk.LabelFrame(online_frame, text=" Test Results ")
        result_frame.pack(fill='both', expand=True, padx=10, pady=10)
        self.result_tree = ttk.Treeview(result_frame, columns=("Payload", "Status", "Time", "Response"), show='headings')
        self.result_tree.heading("Payload", text="Payload")
        self.result_tree.heading("Status", text="Status")
        self.result_tree.heading("Time", text="Time (s)")
        self.result_tree.heading("Response", text="Response Snippet")
        self.result_tree.column("Payload", width=200)
        self.result_tree.column("Status", width=100)
        self.result_tree.column("Time", width=80)
        self.result_tree.column("Response", width=300)
        self.result_tree.pack(fill='both', expand=True, padx=5, pady=5)

        # Scrollbar
        scrollbar = ttk.Scrollbar(result_frame, orient="vertical", command=self.result_tree.yview)
        scrollbar.pack(side='right', fill='y')
        self.result_tree.configure(yscrollcommand=scrollbar.set)

        self.testing = False

    def load_offline_file(self):
        file_path = filedialog.askopenfilename(filetypes=[("PHP Files", "*.php"), ("All Files", "*.*")])
        if file_path:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                self.offline_text.insert(tk.END, content)

    def analyze_offline(self):
        queries = self.offline_text.get(1.0, tk.END).strip().split('\n')
        if not queries or not queries[0]:
            messagebox.showwarning("Input Required", "Please paste Laravel queries.")
            return

        result_win = tk.Toplevel(self.root)
        result_win.title("Offline Analysis Results")
        result_win.geometry("900x600")

        tree = ttk.Treeview(result_win, columns=("Line", "Query", "Risk", "Issue"), show='headings')
        tree.heading("Line", text="Line")
        tree.heading("Query", text="Query Snippet")
        tree.heading("Risk", text="Risk Level")
        tree.heading("Issue", text="Issue")
        tree.pack(fill='both', expand=True, padx=10, pady=10)

        risky_patterns = [
            (r'DB::raw\s*\(', "DB::raw() usage", "High"),
            (r'whereRaw\s*\(', "whereRaw() usage", "High"),
            (r'selectRaw\s*\(', "selectRaw() usage", "High"),
            (r'\.\s*["\'].*\$', "String concat with variable", "High"),
            (r'\$\w+\s*\.\s*["\']', "Variable concat in query", "High"),
        ]

        for idx, query in enumerate(queries, 1):
            query = query.strip()
            if not query:
                continue
            found = False
            for pattern, issue, risk in risky_patterns:
                if re.search(pattern, query, re.IGNORECASE):
                    tree.insert("", "end", values=(idx, query[:100] + "..." if len(query)>100 else query, risk, issue))
                    found = True
            if not found:
                tree.insert("", "end", values=(idx, query[:100] + "..." if len(query)>100 else query, "Low", "No raw usage"))

    def start_online_test(self):
        url = self.url_entry.get().strip()
        param = self.param_entry.get().strip()
        payloads = [p.strip() for p in self.payload_text.get(1.0, tk.END).strip().split('\n') if p.strip()]

        if not url or not param or not payloads:
            messagebox.showerror("Missing Data", "URL, parameter, and payloads are required.")
            return

        self.testing = True
        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.progress.start()
        self.result_tree.delete(*self.result_tree.get_children())
        self.results = []

        threading.Thread(target=self.run_online_test, args=(url, param, payloads), daemon=True).start()

    def stop_online_test(self):
        self.testing = False
        self.start_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self.progress.stop()

    def run_online_test(self, url, param, payloads):
        baseline_time = self.measure_response_time(url, param, "safevalue123")
        if baseline_time < 0:
            self.root.after(0, lambda: messagebox.showerror("Connection Error", "Could not reach target URL."))
            self.root.after(0, self.stop_online_test)
            return

        for payload in payloads:
            if not self.testing:
                break
            start_time = time.time()
            status = "Safe"
            response_time = 0
            response_snippet = ""

            try:
                data = {param: payload} if self.method_var.get() == "POST" else {}
                params = data if self.method_var.get() == "GET" else None
                resp = self.session.request(
                    self.method_var.get(),
                    url,
                    data=data if self.method_var.get() == "POST" else None,
                    params=params,
                    timeout=10,
                    verify=False
                )
                response_time = time.time() - start_time
                soup = BeautifulSoup(resp.text, 'html.parser')
                text = soup.get_text()[:200]
                response_snippet = text.replace('\n', ' ').strip()

                # Detection logic
                error_keywords = ['sql', 'syntax', 'mysql', 'query', 'warning', 'exception']
                if any(k in resp.text.lower() for k in error_keywords):
                    status = "ERROR-BASED"
                elif response_time > max(baseline_time * 2, 5):
                    status = "TIME-BASED"
                elif resp.status_code != 200:
                    status = "HTTP ERROR"

            except Exception as e:
                status = "REQUEST FAILED"
                response_snippet = str(e)[:100]

            self.results.append({
                "payload": payload,
                "status": status,
                "time": f"{response_time:.2f}",
                "response": response_snippet
            })

            self.root.after(0, self.update_result_tree, payload, status, response_time, response_snippet)

        self.root.after(0, self.stop_online_test)

    def measure_response_time(self, url, param, value):
        try:
            start = time.time()
            resp = self.session.request(
                self.method_var.get(),
                url,
                data={param: value} if self.method_var.get() == "POST" else None,
                params={param: value} if self.method_var.get() == "GET" else None,
                timeout=10,
                verify=False
            )
            return time.time() - start
        except:
            return -1

    def update_result_tree(self, payload, status, rtime, snippet):
        tag = "vuln" if status != "Safe" else "safe"
        self.result_tree.insert("", "end", values=(payload, status, f"{rtime:.2f}", snippet), tags=(tag,))
        self.result_tree.tag_configure("vuln", background="#ffcccc")
        self.result_tree.tag_configure("safe", background="#ccffcc")

    def export_results(self):
        if not self.results:
            messagebox.showinfo("No Data", "No test results to export.")
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
        if file_path:
            import csv
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=["payload", "status", "time", "response"])
                writer.writeheader()
                writer.writerows(self.results)
            messagebox.showinfo("Exported", f"Results saved to {file_path}")


if __name__ == "__main__":
    root = tk.Tk()
    app = LaravelSQLiChecker(root)
    root.mainloop()