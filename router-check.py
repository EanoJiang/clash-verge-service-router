"""Clash Verge Rev unlock checks. Python 3.10+, standard library only."""
import contextlib
import http.client as http
import json
import os
import queue
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import hashlib
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

APP = "io.github.clash-verge-rev.clash-verge-rev"
WIN = sys.platform == "win32"
HOME = Path.home()
DATA = (Path(os.environ.get("APPDATA", HOME)) if WIN else HOME/"Library/Application Support")/APP
RUNTIME = DATA/"clash-verge.yaml"
CORE = ([Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))/"clash-verge-service/cores/verge-mihomo.exe",
         Path(os.environ.get("ProgramFiles", "C:/Program Files"))/"Clash Verge/verge-mihomo.exe"] if WIN else
        [base/"Clash Verge.app/Contents/MacOS/verge-mihomo" for base in (Path("/Applications"), HOME/"Applications")])
TARGETS = {
    "Gemini": "https://gemini.google.com/",
    "ChatGPT Web": "https://api.openai.com/compliance/cookie_requirements",
    "Claude": "https://claude.ai/cdn-cgi/trace",
    "Muse AI": "https://muse.ai/",
    "Netflix": "https://www.netflix.com/title/81280792",
    "Disney+": "https://www.disneyplus.com/",
    "Spotify": "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
    "Prime Video": "https://www.primevideo.com/",
    "TikTok": "https://www.tiktok.com/",
    "YouTube Premium": "https://www.youtube.com/premium?hl=en",
    "Bahamut Anime": "https://ani.gamer.com.tw/ajax/getdeviceid.php",
    "哔哩哔哩大陆": "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&qn=0&otype=json&ep_id=307247&fnval=16&module=bangumi",
    "哔哩哔哩港澳台": "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&otype=json&ep_id=183799&fnval=16&module=bangumi",
}
OK, NO, UNKNOWN = "通过", "受限", "未确认"


def group_name(service):
    return "哔哩哔哩" if service.startswith("哔哩哔哩") else service


def classify(service, status, body):
    low = body.lower()
    if any(s in low for s in ("unsupported_country", "not available in your country",
                                "not available in your region", "forbidden-location", "isservicerestricted\":true")):
        return NO
    if status != 200 or not body or any(s in low for s in ("captcha-delivery", "just a moment...", "cf-chl-")):
        return UNKNOWN
    if service in ("Gemini", "Claude"):
        if service == "Gemini":
            m = re.search(r',2,1,200,"([A-Z]{3})', body)
            blocked = "CHN RUS BLR CUB IRN PRK SYR HKG MAC"
        else:
            m = re.search(r"(?m)^loc=([A-Z]{2})\s*$", body)
            blocked = "AF BY CN CU HK IR KP MO RU SY"
        return (NO if m[1] in blocked.split() else OK) if m else UNKNOWN
    if service.startswith("哔哩哔哩") or service in ("ChatGPT Web","Spotify"):
        try:
            data = json.loads(body)
        except ValueError:
            return UNKNOWN
        if service.startswith("哔哩哔哩"):
            return {0: OK, -10403: NO}.get(data.get("code"), UNKNOWN) if isinstance(data,dict) else UNKNOWN
        return OK if isinstance(data,(dict,list)) and data and "error" not in data else UNKNOWN
    markers = {
        "Netflix": r"<title[^>]*>[^<]*(?:netflix|netflix[^<]*watch)",
        "Disney+": r'"region"\s*:\s*"[a-z]{2}"',
        "Prime Video": r'"currentterritory"\s*:\s*"[a-z]{2}"',
        "TikTok": r'"region"\s*:\s*"[a-z]{2}"',
        "YouTube Premium": r'youtube premium|"browseid":"spunlimited"',
        "Muse AI": r"<title[^>]*>[^<]*muse\.ai",
        "Bahamut Anime": r'"animeSn"',
    }
    if service=="Netflix" and ("og:video" not in low and "watch" not in low and "movie" not in low and "series" not in low):
        return UNKNOWN
    return OK if service in markers and re.search(markers[service],body,re.I) else UNKNOWN


def request(port, url):
    u = urlsplit(url)
    conn = http.HTTPSConnection("127.0.0.1",port,timeout=9,context=ssl.create_default_context())
    conn.set_tunnel(u.hostname,443)
    try:
        conn.request("GET",u.path+("?"+u.query if u.query else ""),
                     headers={"Host":u.hostname,"User-Agent":"Mozilla/5.0 Chrome/131.0 Safari/537.36","Accept-Encoding":"identity"})
        resp = conn.getresponse()
        return resp.status,resp.read(2500000).decode("utf8","replace")
    finally:
        conn.close()


def probe(port, service):
    start = time.monotonic()
    status,body = request(port,TARGETS[service])
    ms = max(1,round((time.monotonic()-start)*1000))
    if service == "Bahamut Anime" and status == 200:
        device = str(json.loads(body)["deviceid"])
        status,body = request(port,"https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=37783&device="+quote(device,safe=""))
    result = classify(service,status,body)
    if service == "Netflix":
        s,b = request(port,"https://www.netflix.com/title/70143836")
        if s == status == 404:
            return NO,ms
        if classify(service,s,b) != OK:
            return UNKNOWN,ms
    return result,ms


def field(text,key):
    m = re.search(r"^"+key+r":[ \t]*(.*)$",text,re.M)
    val = m[1].strip() if m else ""
    if val.startswith('"'):
        return json.loads(val)
    return val.strip("'")


class Pipe:
    def __init__(self,path):
        self.file=open(path,"r+b",buffering=0)

    def makefile(self,*args):
        import io
        self.reader=io.BufferedReader(self.file)
        return self.reader

    def sendall(self,data):
        self.file.write(data)

    def close(self):
        if not hasattr(self,'reader'):
            self.file.close()


def api(endpoint,secret,path,node=None):
    conn=http.HTTPConnection("127.0.0.1",endpoint if isinstance(endpoint,int) else 80,timeout=4)
    try:
        if isinstance(endpoint,str):
            if WIN:
                if not endpoint.startswith(r"\\.\pipe\verge-mihomo"):
                    raise ValueError("控制管道不匹配")
                conn.sock=Pipe(endpoint)
            else:
                sock=socket.socket(socket.AF_UNIX)
                sock.settimeout(5)
                sock.connect(endpoint)
                conn.sock=sock
        payload=json.dumps({"name":node}).encode() if node is not None else None
        conn.request("PUT" if payload else "GET",path,payload,{"Authorization":"Bearer "+secret,
                     "Connection":"close","Content-Type":"application/json"})
        res=conn.getresponse()
        data=res.read()
        if res.status not in (200,204):
            raise RuntimeError("控制器拒绝操作")
        return json.loads(data) if data else None
    finally:
        conn.close()


def location():
    text=RUNTIME.read_text(encoding="utf-8-sig")
    ep=field(text,"external-controller-pipe" if WIN else "external-controller-unix")
    if WIN and "sidecar-release-" in ep:
        import ctypes
        service=ep.replace("sidecar-release-","production-")
        if ctypes.windll.kernel32.WaitNamedPipeW(service,100):
            root=CORE[0].parents[1]/"users"/ep.split("-")[-1]/"runtime"
            return service,root
    if not WIN:
        if ep and Path(ep).is_socket():
            return ep,DATA
        procs=subprocess.check_output(["/bin/ps","-axww","-o","command="],text=True)
        candidates=[]
        for cmd in procs.splitlines():
            if "verge-mihomo" not in cmd or "-ext-ctl-unix" not in cmd:
                continue
            match=re.search(r"-ext-ctl-unix[= ]+([^ ]+)",cmd)
            root=re.search(r" -d (.+?) -f ",cmd)
            if match and root and ("clash-verge" in cmd.lower() or "Clash Verge" in cmd):
                sock=match[1]
                folder=Path(root[1].strip('"'))
                if Path(sock).is_socket() and (folder/"config.yaml").is_file() and folder.is_absolute():
                    if (folder/"config.yaml").read_bytes() == RUNTIME.read_bytes():
                        return sock,folder
                    candidates.append((sock,folder))
        if len(candidates)==1:
            sock,folder=candidates[0]
            local=RUNTIME.read_text(encoding="utf-8-sig")
            runtime=(folder/"config.yaml").read_text(encoding="utf-8-sig")
            # Avoid attaching to another Mac user's service instance.
            urls=lambda cfg: set(re.findall(r"(?m)^    url: (.+)$",cfg.split("proxy-providers:",1)[-1].split("proxy-groups:",1)[0]))
            if urls(local) and urls(local)==urls(runtime):
                return sock,folder
    return ep,DATA


def live(path,node=None):
    ep,_=location()
    if not ep:
        raise RuntimeError("未发现本地控制接口，请启动 Clash Verge")
    return api(ep,"",path,node)


def active():
    return live("/proxies")["proxies"]


def snapshot(service):
    g=group_name(service)
    data=active()[g]
    nodes=data["all"]
    if data["type"].lower()!="selector" or not nodes:
        raise RuntimeError("请启用生成器导出的配置")
    m=re.match(r"^\[(Source\d+)\] ",nodes[0])
    if not m or not all(n.startswith(m[0]) for n in nodes):
        raise RuntimeError("策略组来源不匹配")
    source=m[1]
    raw=RUNTIME.read_text(encoding="utf-8-sig")
    section=raw.split("proxy-providers:",1)[-1].split("\n  "+source+":",1)[-1]
    block=re.split(r"\n[^ ]|\n  [^ ]",section,maxsplit=1)[0]
    url=field(block.replace("\n    ","\n"),"url")
    if not url.startswith(("http://","https://")):
        raise RuntimeError("请使用本工具导出的 HTTP 订阅")
    digest=hashlib.md5(url.encode(),usedforsecurity=False).hexdigest()
    cache=location()[1]/"proxies"/digest
    if not cache.is_file() and (DATA/"proxies"/digest).is_file():
        cache=DATA/"proxies"/digest
    if not cache.is_file():
        raise RuntimeError("订阅缓存未就绪，请在代理集合中更新订阅")
    return cache,cache.stat().st_mtime_ns,source,tuple(nodes),data["now"]


def freeport():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def isolated(core,state):
    cache,_,source,nodes,_=state
    with tempfile.TemporaryDirectory(prefix="router-check-") as folder:
        root=Path(folder)
        shutil.copyfile(cache,root/"nodes.yaml")
        port,ctl=freeport(),freeport()
        while port==ctl:
            ctl=freeport()
        token=secrets.token_hex(24)
        config={"port":port,"bind-address":"127.0.0.1","allow-lan":False,"mode":"rule",
                "external-controller":f"127.0.0.1:{ctl}","secret":token,
                "proxy-providers":{"test":{"type":"file","path":"./nodes.yaml",
                    "exclude-filter":"剩余流量|距离下次|套餐到期|不可用请|官网地址",
                    "override":{"additional-prefix":f"[{source}] "}}},
                "proxy-groups":[{"name":"Check","type":"select","use":["test"]}],
                "rules":["MATCH,Check"]}
        (root/"config.yaml").write_text(json.dumps(config),encoding="utf8")
        proc=subprocess.Popen([str(core),"-d",folder],cwd=folder,stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              creationflags=subprocess.CREATE_NO_WINDOW if WIN else 0)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("独立内核启动失败")
                try:
                    available=api(ctl,token,"/proxies/Check")["all"]
                    if set(nodes)<=set(available):
                        break
                except (OSError,http.HTTPException,RuntimeError):
                    pass
                time.sleep(.1)
            else:
                raise RuntimeError("订阅与当前组不一致，请刷新订阅")
            if proc.poll() is not None:
                raise RuntimeError("独立内核启动失败")
            def choose(name):
                if name not in nodes or proc.poll() is not None:
                    raise RuntimeError("检测中断")
                api(ctl,token,"/proxies/Check",name)
                if api(ctl,token,"/proxies/Check")["now"]!=name:
                    raise RuntimeError("节点未就绪")
            yield port,choose
        finally:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def best(results):
    return min((r for r in results if r[1]==OK and r[2]>0),key=lambda r:r[2],default=None)


def apply(service,state,results):
    winner=best(results)
    if not winner or snapshot(service)!=state or winner[0] not in state[3]:
        raise RuntimeError("配置或节点已变化，请重新检测")
    g="/proxies/"+quote(group_name(service),safe="")
    live(g,winner[0])
    if live(g)["now"]!=winner[0]:
        raise RuntimeError("切换未确认，请检查 Clash")
    return winner[0]


def main():
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
    root=tk.Tk()
    root.title("服务解锁检测 · Clash Verge")
    root.geometry("730x520")
    root.minsize(560,400)
    frame=ttk.Frame(root,padding=18)
    frame.pack(fill="both",expand=True)
    frame.columnconfigure(0,weight=1)
    frame.rowconfigure(3,weight=1)
    service=tk.StringVar()
    status=tk.StringVar(value="先在 Clash Verge 中启用分流配置")
    ttk.Label(frame,text="检测专用订阅",font=("TkDefaultFont",16,"bold")).grid(row=0,column=0,sticky="w")
    bar=ttk.Frame(frame)
    bar.grid(row=1,column=0,sticky="ew",pady=10)
    pick=ttk.Combobox(bar,state="readonly",textvariable=service,width=21)
    pick.pack(side="left")
    refresh=ttk.Button(bar,text="刷新")
    refresh.pack(side="left",padx=6)
    run=ttk.Button(bar,text="开始检测")
    run.pack(side="right")
    ttk.Label(frame,textvariable=status,wraplength=540).grid(row=2,column=0,sticky="w")
    table=ttk.Treeview(frame,columns=("node","status","delay"),show="headings")
    for key,title,width in [("node","节点",300),("status","解锁预检",85),("delay","响应耗时",90)]:
        table.heading(key,text=title)
        table.column(key,width=width,minwidth=60)
    table.grid(row=3,column=0,sticky="nsew",pady=10)
    scroll=ttk.Scrollbar(frame,command=table.yview)
    scroll.grid(row=3,column=1,sticky="ns")
    table.configure(yscrollcommand=scroll.set)
    ttk.Label(frame,text="仅检查公开页面和地区信号，不代表登录、付费或播放一定可用。").grid(row=4,column=0,sticky="w")
    use=ttk.Button(frame,text="自动选择通过检测的最低延迟节点（仅本次）")
    events=queue.Queue()
    stop=threading.Event()
    results=[]
    state=None
    busy=False
    closing=False
    core=next((c for c in CORE if c.is_file()),None)

    def clear(*_):
        results.clear()
        table.delete(*table.get_children())
        use.grid_remove()
        status.set("逐个检测本组节点，消耗少量流量，不切换现用节点。")

    def reload():
        clear()
        service.set("")
        run.configure(state="disabled")
        try:
            data=active()
            choices=[s for s in TARGETS if group_name(s) in data]
            pick.configure(values=choices)
            if not choices:
                status.set("没有预设服务组。请先导入并启用生成器导出的 YAML。")
                return
            pick.current(0)
            run.configure(state="normal")
        except Exception:
            status.set("无法连接 Clash Verge。请确认客户端已启动，且本地控制接口可用。")

    def worker(name,initial,exe):
        try:
            with isolated(exe,initial) as (port,choose):
                for n in initial[3]:
                    if stop.is_set():
                        break
                    choose(n)
                    try:
                        result,ms=probe(port,name)
                    except Exception:
                        result,ms=UNKNOWN,0
                    events.put(("row",(n,result,ms)))
            events.put(("end",None))
        except Exception as ex:
            events.put(("error",str(ex) if type(ex) is RuntimeError else "内核启动或订阅读取失败，请检查权限。"))

    def start():
        nonlocal busy,state,core
        if busy:
            stop.set()
            status.set("停止中，正在结束当前请求…")
            return
        clear()
        if not core:
            path=filedialog.askopenfilename(title="选择 Clash Verge 的 verge-mihomo 内核")
            if not path:
                return
            core=Path(path)
            if core.name not in ("verge-mihomo.exe","verge-mihomo","mihomo","mihomo.exe"):
                core=None
                status.set("请选择可信的 Mihomo 可执行文件")
                return
        try:
            state=snapshot(service.get())
        except Exception as err:
            status.set(str(err) if type(err) is RuntimeError else "无法读取节点缓存。请刷新订阅并检查文件权限。")
            return
        if not messagebox.askokcancel("开始检测",f"将通过 {len(state[3])} 个节点访问 {service.get()}，会消耗订阅流量。继续吗？"):
            return
        stop.clear()
        busy=True
        status.set(f"正在检测 0 / {len(state[3])}")
        pick.configure(state="disabled")
        refresh.configure(state="disabled")
        run.configure(text="停止")
        threading.Thread(target=worker,args=(service.get(),state,core),daemon=False).start()

    def poll():
        nonlocal busy
        while not events.empty():
            kind,item=events.get()
            if kind=="row":
                results.append(item)
                table.insert("","end",values=(item[0],item[1],str(item[2])+" ms" if item[2] else "—"))
                status.set(f"正在检测 {len(results)} / {len(state[3])}")
                continue
            busy=False
            if closing:
                root.destroy()
                return
            pick.configure(state="readonly")
            refresh.configure(state="normal")
            run.configure(text="重新检测")
            winner=best(results)
            if kind=="error" or stop.is_set():
                status.set(item or "已停止，未切换节点。")
            elif winner:
                status.set(f"通过 {sum(r[1]==OK for r in results)} / {len(results)}　最快 {winner[0]} · {winner[2]} ms")
                use.grid(row=5,column=0,sticky="e",pady=8)
            else:
                status.set("没有确认通过的节点，保留原选择。")
        root.after(150,poll)

    def switch():
        if not messagebox.askyesno("确认切换",f"仅切换「{group_name(service.get())}」至本次最快节点？\n{best(results)[0]}"):
            return
        try:
            status.set("已切换至 "+apply(service.get(),state,results))
        except Exception:
            status.set("配置变化或切换未确认，请刷新 Clash 后重测。")
        use.grid_remove()

    def close():
        nonlocal closing
        if busy:
            closing=True
            stop.set()
            status.set("正在关闭独立内核…")
        else:
            root.destroy()

    root.protocol("WM_DELETE_WINDOW",close)
    pick.bind("<<ComboboxSelected>>",clear)
    refresh.config(command=reload)
    run.config(command=start)
    use.config(command=switch)
    root.after(100,reload)
    poll()
    root.mainloop()


if __name__=="__main__":
    main()
