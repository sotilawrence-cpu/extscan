#!/usr/bin/env python3
"""ExtScan desktop dashboard (Tkinter, standard library only)."""
from __future__ import annotations
import json, os, queue, subprocess, sys, threading
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

APP_DIR = Path(__file__).resolve().parent

class ExtScanGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ExtScan 2.3 | Security Assessment Dashboard")
        self.geometry("1100x760")
        self.minsize(900, 650)
        self.configure(bg="#101827")
        self.events = queue.Queue()
        self.process = None
        self.config_path = tk.StringVar(value=str(APP_DIR / "config.json"))
        self.output_dir = tk.StringVar(value=str(APP_DIR / "scan_output"))
        self.local_url = tk.StringVar(value="http://127.0.0.1:8000")
        self.authorized = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready")
        self.metric_vars = {k: tk.StringVar(value="—") for k in ("reports", "findings", "high", "latest")}
        self._style(); self._build(); self.refresh_dashboard(); self.after(120, self._poll_events)

    def _style(self):
        s=ttk.Style(self); s.theme_use("clam")
        s.configure("TFrame", background="#101827")
        s.configure("Card.TFrame", background="#1b293b")
        s.configure("TLabel", background="#101827", foreground="#e7eef8", font=("Segoe UI",10))
        s.configure("Title.TLabel", font=("Segoe UI",22,"bold"), foreground="#ffffff")
        s.configure("Sub.TLabel", foreground="#9fb0c5")
        s.configure("CardTitle.TLabel", background="#1b293b", foreground="#9fb0c5", font=("Segoe UI",9,"bold"))
        s.configure("Metric.TLabel", background="#1b293b", foreground="#ffffff", font=("Segoe UI",22,"bold"))
        s.configure("TLabelframe", background="#101827", foreground="#dce8f7")
        s.configure("TLabelframe.Label", background="#101827", foreground="#9fc5ff", font=("Segoe UI",10,"bold"))
        s.configure("TButton", padding=7)
        s.configure("Treeview", background="#1b293b", fieldbackground="#1b293b", foreground="#e7eef8", rowheight=25)
        s.configure("Treeview.Heading", background="#26384f", foreground="#ffffff")

    def _build(self):
        outer=ttk.Frame(self,padding=18); outer.pack(fill="both",expand=True)
        header=ttk.Frame(outer); header.pack(fill="x")
        ttk.Label(header,text="ExtScan",style="Title.TLabel").pack(side="left")
        ttk.Label(header,text="2.3  •  SECURITY ASSESSMENT DASHBOARD",style="Sub.TLabel").pack(side="left",padx=14,pady=(9,0))
        ttk.Label(outer,text="Authorized asset monitoring · Local testing · Report review",style="Sub.TLabel").pack(anchor="w",pady=(2,15))
        cards=ttk.Frame(outer); cards.pack(fill="x",pady=(0,14))
        for i,(key,title) in enumerate((("reports","REPORTS"),("findings","FINDINGS"),("high","HIGH / CRITICAL"),("latest","LATEST REPORT"))):
            c=ttk.Frame(cards,style="Card.TFrame",padding=14); c.grid(row=0,column=i,sticky="nsew",padx=(0 if i==0 else 8,0)); cards.columnconfigure(i,weight=1)
            ttk.Label(c,text=title,style="CardTitle.TLabel").pack(anchor="w")
            ttk.Label(c,textvariable=self.metric_vars[key],style="Metric.TLabel").pack(anchor="w",pady=(5,0))
        tabs=ttk.Notebook(outer); tabs.pack(fill="both",expand=True)
        dash=ttk.Frame(tabs,padding=12); tabs.add(dash,text="Dashboard")
        settings=ttk.Frame(tabs,padding=12); tabs.add(settings,text="Run & Configure")
        reports=ttk.Frame(tabs,padding=12); tabs.add(reports,text="Reports")
        self._dashboard_tab(dash); self._settings_tab(settings); self._reports_tab(reports)
        footer=ttk.Frame(outer); footer.pack(fill="x",pady=(10,0))
        ttk.Label(footer,textvariable=self.status_var,style="Sub.TLabel").pack(side="left")
        ttk.Button(footer,text="Refresh dashboard",command=self.refresh_dashboard).pack(side="right")

    def _dashboard_tab(self,parent):
        left=ttk.LabelFrame(parent,text="Finding severity overview",padding=10); left.pack(side="left",fill="both",expand=True,padx=(0,8))
        self.chart=tk.Canvas(left,bg="#1b293b",highlightthickness=0,height=260); self.chart.pack(fill="both",expand=True)
        right=ttk.LabelFrame(parent,text="Recent activity",padding=10); right.pack(side="left",fill="both",expand=True,padx=(8,0))
        self.activity=tk.Text(right,height=15,bg="#142235",fg="#dce8f7",insertbackground="white",relief="flat",wrap="word")
        self.activity.pack(fill="both",expand=True)
        self.activity.insert("end","Dashboard ready. Validate your configuration or run a localhost check from Run & Configure.\n")
        self.activity.configure(state="disabled")

    def _settings_tab(self,parent):
        paths=ttk.LabelFrame(parent,text="Project settings",padding=10); paths.pack(fill="x")
        self._path_row(paths,"Configuration file",self.config_path,self._choose_config,0)
        self._path_row(paths,"Reports directory",self.output_dir,self._choose_output,1)
        local=ttk.LabelFrame(parent,text="Local-only test",padding=10); local.pack(fill="x",pady=12)
        ttk.Label(local,text="Loopback URL (127.0.0.1 or ::1):").grid(row=0,column=0,sticky="w")
        ttk.Entry(local,textvariable=self.local_url).grid(row=1,column=0,sticky="ew",pady=(5,0))
        ttk.Button(local,text="Run local check",command=self.run_local).grid(row=1,column=1,padx=8)
        local.columnconfigure(0,weight=1)
        actions=ttk.LabelFrame(parent,text="Assessment actions",padding=10); actions.pack(fill="x")
        row=ttk.Frame(actions); row.pack(anchor="w")
        ttk.Button(row,text="Validate configuration",command=self.validate).pack(side="left")
        ttk.Button(row,text="Open reports folder",command=self.open_reports).pack(side="left",padx=8)
        ttk.Button(row,text="Refresh reports",command=self.refresh_dashboard).pack(side="left")
        ttk.Checkbutton(actions,text="I have written authorization for every configured asset",variable=self.authorized).pack(anchor="w",pady=10)
        ttk.Button(actions,text="Start authorized assessment",command=self.run_full).pack(anchor="w")
        ttk.Label(actions,text="Full assessments contact configured systems. Use only assets you own or are explicitly authorized to assess.",style="Sub.TLabel",wraplength=850).pack(anchor="w",pady=(9,0))
        console=ttk.LabelFrame(parent,text="Live command output",padding=8); console.pack(fill="both",expand=True,pady=(12,0))
        self.log=tk.Text(console,height=10,bg="#0b1421",fg="#dce8f7",insertbackground="white",relief="flat",wrap="word")
        sb=ttk.Scrollbar(console,command=self.log.yview); self.log.configure(yscrollcommand=sb.set)
        self.log.pack(side="left",fill="both",expand=True); sb.pack(side="right",fill="y")

    def _reports_tab(self,parent):
        bar=ttk.Frame(parent); bar.pack(fill="x")
        ttk.Button(bar,text="Refresh",command=self.refresh_dashboard).pack(side="left")
        ttk.Button(bar,text="Open selected report",command=self.open_selected).pack(side="left",padx=8)
        cols=("file","modified","type"); self.tree=ttk.Treeview(parent,columns=cols,show="headings")
        for col,width in (("file",560),("modified",190),("type",100)):
            self.tree.heading(col,text=col.title()); self.tree.column(col,width=width,anchor="w")
        self.tree.pack(fill="both",expand=True,pady=10)
        previewbox=ttk.LabelFrame(parent,text="Report preview",padding=8); previewbox.pack(fill="both",expand=True)
        self.preview=tk.Text(previewbox,height=9,bg="#142235",fg="#dce8f7",relief="flat",wrap="word")
        ps=ttk.Scrollbar(previewbox,command=self.preview.yview); self.preview.configure(yscrollcommand=ps.set)
        self.preview.pack(side="left",fill="both",expand=True); ps.pack(side="right",fill="y")
        self.tree.bind("<<TreeviewSelect>>",self.preview_selected)

    def _path_row(self,p,label,var,cmd,row):
        ttk.Label(p,text=label).grid(row=row,column=0,sticky="w",pady=4)
        ttk.Entry(p,textvariable=var).grid(row=row,column=1,sticky="ew",padx=8,pady=4)
        ttk.Button(p,text="Browse…",command=cmd).grid(row=row,column=2,pady=4); p.columnconfigure(1,weight=1)
    def _choose_config(self):
        p=filedialog.askopenfilename(initialdir=APP_DIR,filetypes=[("JSON files","*.json")]); self.config_path.set(p) if p else None
    def _choose_output(self):
        p=filedialog.askdirectory(initialdir=self.output_dir.get()); self.output_dir.set(p) if p else None
    def _append(self,msg):
        self.log.insert("end",msg.rstrip()+"\n"); self.log.see("end")
        self.activity.configure(state="normal"); self.activity.insert("end",msg.rstrip()+"\n"); self.activity.see("end"); self.activity.configure(state="disabled")
    def _start(self,args):
        if self.process and self.process.poll() is None: messagebox.showinfo("Busy","Wait for the current task to finish."); return
        cfg=Path(self.config_path.get()).expanduser()
        if not cfg.is_file(): messagebox.showerror("Missing configuration",f"Cannot find {cfg}"); return
        cmd=[sys.executable,str(APP_DIR/"extscan.py"),"--config",str(cfg),"--out",self.output_dir.get(),*args]
        self._append("$ "+subprocess.list2cmdline(cmd)); self.status_var.set("Running…")
        threading.Thread(target=self._worker,args=(cmd,),daemon=True).start()
    def _worker(self,cmd):
        try:
            self.process=subprocess.Popen(cmd,cwd=APP_DIR,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="replace")
            for line in self.process.stdout or []: self.events.put(("log",line.rstrip()))
            self.events.put(("done",str(self.process.wait())))
        except Exception as e: self.events.put(("error",str(e)))
    def _poll_events(self):
        try:
            while True:
                kind,val=self.events.get_nowait()
                if kind=="log": self._append(val)
                elif kind=="done": self.status_var.set(f"Finished · exit code {val}"); self.refresh_dashboard()
                else: self.status_var.set("Error"); self._append("ERROR: "+val)
        except queue.Empty: pass
        self.after(120,self._poll_events)
    def validate(self): self._start(["--validate-config"])
    def run_local(self): self._start(["--local-test-url",self.local_url.get().strip()])
    def run_full(self):
        if not self.authorized.get(): messagebox.showwarning("Authorization required","Confirm written authorization first."); return
        if messagebox.askyesno("Confirm scope","Have you verified written authorization and scope for every configured asset?"): self._start(["--i-have-authorization"])
    def _files(self):
        folder=Path(self.output_dir.get()).expanduser(); folder.mkdir(parents=True,exist_ok=True)
        return sorted([p for p in folder.glob("*") if p.is_file() and p.suffix.lower() in (".json",".md")],key=lambda p:p.stat().st_mtime,reverse=True)
    def refresh_dashboard(self):
        try: files=self._files()
        except Exception: files=[]
        jsonfiles=[p for p in files if p.suffix.lower()==".json"]
        total=high=0; levels={"Critical":0,"High":0,"Medium":0,"Low":0,"Info":0}
        for p in jsonfiles:
            try:
                data=json.loads(p.read_text(encoding="utf-8")); findings=data.get("findings",[])
                if isinstance(findings,list):
                    total+=len(findings)
                    for f in findings:
                        sev=str(f.get("severity","Info")).title() if isinstance(f,dict) else "Info"
                        if sev not in levels: sev="Info"
                        levels[sev]+=1
            except Exception: continue
        high=levels["High"]+levels["Critical"]
        self.metric_vars["reports"].set(str(len(files))); self.metric_vars["findings"].set(str(total)); self.metric_vars["high"].set(str(high))
        self.metric_vars["latest"].set(files[0].name[:18]+("…" if len(files[0].name)>18 else "") if files else "None")
        self._draw_chart(levels)
        if hasattr(self,"tree"):
            for item in self.tree.get_children(): self.tree.delete(item)
            for p in files:
                self.tree.insert("","end",iid=str(p),values=(p.name,datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),p.suffix[1:].upper()))
    def _draw_chart(self,levels):
        if not hasattr(self,"chart"): return
        c=self.chart; c.delete("all"); c.update_idletasks(); w=max(c.winfo_width(),300); h=max(c.winfo_height(),220)
        colors={"Critical":"#ef4444","High":"#f97316","Medium":"#eab308","Low":"#22c55e","Info":"#60a5fa"}
        maximum=max(levels.values()) if any(levels.values()) else 1
        c.create_text(15,15,text="Findings by severity",anchor="nw",fill="#e7eef8",font=("Segoe UI",12,"bold"))
        for i,(name,count) in enumerate(levels.items()):
            y=55+i*38; c.create_text(16,y+9,text=name,anchor="w",fill="#dce8f7")
            x=105; barw=(w-190)*count/maximum if count else 0
            c.create_rectangle(x,y,x+max(barw,2),y+18,fill=colors[name],outline="")
            c.create_text(w-55,y+9,text=str(count),fill="#ffffff")
        if not sum(levels.values()): c.create_text(w/2,h-22,text="No parsed findings yet",fill="#9fb0c5")
    def preview_selected(self,event=None):
        sel=self.tree.selection()
        if not sel:return
        p=Path(sel[0])
        try: text=p.read_text(encoding="utf-8")
        except Exception as e: text=str(e)
        self.preview.delete("1.0","end"); self.preview.insert("end",text[:30000])
    def open_selected(self):
        sel=self.tree.selection()
        if not sel: messagebox.showinfo("Select a report","Choose a report first."); return
        p=Path(sel[0])
        try:
            if sys.platform=="win32": os.startfile(p)
            elif sys.platform=="darwin": subprocess.Popen(["open",str(p)])
            else: subprocess.Popen(["xdg-open",str(p)])
        except Exception as e: messagebox.showerror("Cannot open report",str(e))
    def open_reports(self):
        folder=Path(self.output_dir.get()).expanduser(); folder.mkdir(parents=True,exist_ok=True)
        try:
            if sys.platform=="win32": os.startfile(folder)
            elif sys.platform=="darwin": subprocess.Popen(["open",str(folder)])
            else: subprocess.Popen(["xdg-open",str(folder)])
        except Exception as e: messagebox.showerror("Cannot open folder",str(e))

if __name__=="__main__": ExtScanGUI().mainloop()
