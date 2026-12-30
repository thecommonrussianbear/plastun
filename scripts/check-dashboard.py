"""Exercise real Tk controls with temporary state and a network-free backend."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import sys
import tempfile
import tkinter as tk
from tkinter import ttk

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"debian"))
import dashboard


def widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from widgets(child)


def check(folder):
    config=folder/"sources.json"
    config.write_text(json.dumps({"automatic_updates":False,"preview_enabled":False}))
    (folder/"countries.json").write_text('{"DE":{"vless":25}}')
    (folder/"routes.json").write_text(json.dumps({"Checked":1,"Total":1,"Servers":[
        {"ID":"0123456789abcdef","Protocol":"vless","Country":"DE","MS":25,"IP":"192.0.2.4","Source":"test"}]}))
    app=SimpleNamespace(config=config,children=False,mode="proxy",exit_label="",tick=lambda:None)
    app.start=lambda:setattr(app,"children",True)
    app.stop=lambda:setattr(app,"children",False)
    root=tk.Tk()
    if len(sys.argv)>1:
        root.tk.call("tk","scaling",float(sys.argv[1])*96/72)
    errors=[]
    def failed(_,error,trace):
        errors.append(error)
        root.quit()
    root.report_callback_exception=failed
    def invoke(name):
        next(w for w in widgets(root) if isinstance(w,ttk.Button) and w.cget("text")==name).invoke()
    def begin():
        root.update_idletasks()
        for widget in widgets(root):
            if isinstance(widget,(ttk.Button,ttk.Menubutton,ttk.Checkbutton,ttk.Combobox)):
                assert widget.winfo_ismapped(),widget
                dx=widget.winfo_rootx()-root.winfo_rootx()
                dy=widget.winfo_rooty()-root.winfo_rooty()
                assert dx>=0 and dy>=0 and dx+widget.winfo_width()<=root.winfo_width() and dy+widget.winfo_height()<=root.winfo_height(),widget
        fixed=next(w for w in widgets(root) if isinstance(w,ttk.Checkbutton) and w.cget("text")=="Фиксированный выход Tor")
        assert not fixed.instate(["selected"])
        fixed.invoke()
        boxes=[w for w in widgets(root) if isinstance(w,ttk.Combobox)]
        assert len(boxes)==5
        assert boxes[0].get()=="VPN"
        boxes[0].tk.call(boxes[0].cget("postcommand"))
        assert tuple(boxes[0]["values"])==("VPN","Tor")
        advanced=next(w for w in widgets(root) if isinstance(w,ttk.Menubutton) and w.cget("text")=="Дополнительно · Протокол VPN")
        menu=advanced.nametowidget(str(advanced.cget("menu")))
        menu.tk.call(menu.cget("postcommand"))
        choices={menu.entrycget(i,"label"):i for i in range(menu.index("end")+1)}
        assert "Tor" not in choices
        menu.invoke(choices["VLESS"])
        boxes[1].set("Минимальная задержка")
        heading=next(w for w in widgets(root) if isinstance(w,ttk.Label) and w.cget("text").startswith("Страна"))
        heading.event_generate("<Button-1>",x=3,y=3)
        dialog=next(w for w in widgets(root) if isinstance(w,tk.Toplevel))
        search=next(w for w in widgets(dialog) if isinstance(w,ttk.Entry))
        # Let Tk dispatch native map and activation events. The test must
        # never assign focus itself, even on a headless Windows runner.
        root.after(25, check_focus, dialog, search, boxes, 80)
    def check_focus(dialog, search, boxes, remaining):
        ready = search.winfo_viewable() and dialog.focus_lastfor() == search
        if sys.platform == "win32":
            ready = ready and dialog.focus_get() == search
        if not ready and remaining:
            root.after(25, check_focus, dialog, search, boxes, remaining - 1)
            return
        assert ready, "Country search has no input focus"
        search.insert(0,"de")
        results=next(w for w in widgets(dialog) if isinstance(w,tk.Listbox))
        assert results.size()==1 and results.get(0).startswith("DE ")
        search.delete(0,tk.END)
        search.insert(0,"Герм")
        results=next(w for w in widgets(dialog) if isinstance(w,tk.Listbox))
        assert results.size()==1 and results.get(0).startswith("DE ")
        invoke("Выбрать")
        assert boxes[2].get().startswith("DE ")
        invoke("Рейтинг и источники")
        tree=next(w for w in widgets(root) if isinstance(w,ttk.Treeview))
        assert tree.get_children()==("0123456789abcdef",)
        tree.selection_set("0123456789abcdef")
        invoke("Избранное")
        invoke("Подключить")
        root.after(1300,verify)
    def verify():
        policy=json.loads(config.read_text())
        assert policy["profile_mode"]=="vless" and policy["exit_country"]=="de"
        assert policy["strategy"]=="latency"
        assert policy["fixed_exit"] is True
        assert policy["route_rules"]==["favorite:0123456789abcdef"]
        assert app.children
        invoke("Сменить сервер")
        root.after(950,stop)
    def stop():
        assert (folder/"next").exists()
        invoke("Отключить")
        root.after(950,root.quit)
    root.after(200,begin)
    root.after(12000,lambda:failed(None,TimeoutError("dashboard"),None))
    with patch.object(tk,"Tk",return_value=root),patch.dict(sys.modules,{"tray_win":SimpleNamespace(start=lambda events:None)}):
        dashboard.run(app,folder,folder/"unused")
    if errors:raise errors[0]
    assert not app.children
    print("Tk dashboard passed")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:check(Path(tmp))
