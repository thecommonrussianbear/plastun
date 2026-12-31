"""Desktop interface. All native lifecycle calls share one worker."""
from concurrent.futures import ThreadPoolExecutor
import queue
import os
import webbrowser
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import json
import resources
import settings_ui


def run(app,folder,binary,hidden=False):
    root=tk.Tk()
    root.title("Plastun")
    panel=ttk.Frame(root,padding=14)
    panel.pack(fill="both",expand=True)
    preview=settings_ui.Profiles(binary,folder,getattr(app,"preview_tor",None),
                                 portable_data=getattr(app,"portable_data",None))
    pool=ThreadPoolExecutor(1)
    events=queue.Queue()
    cfg=resources.settings(app.config)
    state=tk.StringVar(value="Отключено")
    error=tk.StringVar()
    ttk.Label(panel,text="Plastun",font=("Arial",16,"bold")).pack(anchor="w")
    ttk.Label(panel,textvariable=state,wraplength=490).pack(anchor="w",pady=(2,8))
    def button(parent,text,key):
        widget=ttk.Button(parent,text=text,command=lambda:events.put(key))
        widget.pack(side="left",fill="x",expand=True,padx=2)
        return widget
    controls=ttk.Frame(panel)
    controls.pack(fill="x",pady=(0,10))
    connect=button(controls,"Подключить","switch")
    connect.configure(default="active",padding=7)
    rotate_button=button(controls,"Сменить сервер","rotate")
    form=ttk.Frame(panel)
    form.pack(fill="x")
    form.columnconfigure(1,weight=1)
    def options(label,values,initial):
        row=form.grid_size()[1]
        heading=ttk.Label(form,text=label)
        heading.grid(row=row,column=0,sticky="w",padx=(0,12))
        box=ttk.Combobox(form,values=values,state="readonly",width=29)
        box.heading_label=heading
        box.set(initial)
        box.grid(row=row,column=1,sticky="ew",pady=3)
        return box
    def labelled(label,labels,key):
        box=options(label,tuple(labels.values()),labels[key])
        codes={text:code for code,text in labels.items()}
        return lambda:codes[box.get()]
    if cfg["strict_privacy"]:
        options("Тип подключения",[],resources.MODE_LABELS["tor"]).configure(state="disabled")
        def selected_mode():return "tor"
    else:
        mode_box=options("Тип подключения",[],resources.type_label(cfg["profile_mode"]))
        protocol=tk.StringVar(value="auto" if cfg["profile_mode"]=="tor" else cfg["profile_mode"])
        def selected_mode():return "tor" if mode_box.get()=="Tor" else protocol.get()
        def change_type(event):
            protocol.set("auto")
            advanced.configure(state="disabled" if selected_mode()=="tor" else "normal")
        mode_box.bind("<<ComboboxSelected>>",change_type)
        def populate_modes():
            code=country.get().split()[0].lower()
            mode_box["values"]=[label for _,label in settings_ui.connection_types(current_stats(),"" if code=="авто" else code)]
        mode_box.configure(postcommand=populate_modes)
    selected_strategy=labelled("Стратегия",resources.STRATEGY_LABELS,cfg["strategy"])
    country=options("Страна · поиск Ctrl+F",[],cfg["exit_country"].upper() or "Авто")
    systems={"proxy":"Системный прокси"}
    if hasattr(app,"mode") and os.getenv("PLASTUN_PACKAGE")!="flatpak":systems["vpn"]="VPN / TUN"
    network=labelled("Режим системы",systems,getattr(app,"mode","proxy"))
    minutes=options("Обновление списков, мин",[5,15,30,60,180,360,720,1440],str(cfg["refresh_minutes"]))
    def current_stats():
        stats={}
        if not cfg["strict_privacy"]:
            try:stats=json.loads((folder/"countries.json").read_text(encoding="utf-8"))
            except (ValueError,OSError):pass
            if not isinstance(stats,dict):stats={}
            settings_ui.merge_tor(stats,folder)
        return stats
    def current_countries():
        return settings_ui.countries(current_stats(),selected_mode())
    def populate():
        country["values"]=[label for _,label in current_countries()]
    country.configure(postcommand=populate)
    def find_country(event=None):
        win=tk.Toplevel(root)
        win.transient(root)
        win.title("Страна")
        win.geometry("520x440")
        query=tk.StringVar()
        ttk.Label(win,text="Название или код страны").pack(anchor="w",padx=10)
        entry=ttk.Entry(win,textvariable=query)
        entry.pack(fill="x",padx=10)
        choices=tk.Listbox(win,exportselection=False)
        choices.pack(fill="both",expand=True,padx=10,pady=8)
        visible=[]
        def draw(*_):
            if not win.winfo_exists():return
            rows=dict(current_countries())
            text=query.get().casefold().strip()
            filtered=[(key,rows[key]) for key in rows if not text or key.startswith(text)
                      or text in ("Авто" if not key else settings_ui.EXIT_COUNTRY_NAMES[key.upper()]).casefold()]
            if filtered==visible:return
            index=choices.curselection()
            code=visible[index[0]][0] if index else country.get().split()[0].lower()
            scroll=choices.yview()[0]
            visible[:]=filtered
            choices.delete(0,tk.END)
            for _,label in visible:choices.insert(tk.END,label)
            if visible:
                chosen=next((n for n,row in enumerate(visible) if row[0]==code),0)
                choices.selection_set(chosen)
                choices.yview_moveto(scroll)
                if not index:choices.see(chosen)
        def refresh():
            if win.winfo_exists():
                draw()
                win.after(500,refresh)
        def select(event=None):
            selected=choices.curselection()
            if selected:
                country.set(visible[selected[0]][1])
                win.destroy()
        query.trace_add("write",draw)
        entry.bind("<Return>",select)
        choices.bind("<Return>",select)
        choices.bind("<Double-Button-1>",select)
        win.bind("<Escape>",lambda event:win.destroy())
        ttk.Button(win,text="Выбрать",command=select).pack(pady=6)
        refresh()
        # On Windows activation of the top-level window may reset an
        # earlier focus request made while the child widgets are mapping.
        def focus_search():
            if not entry.winfo_viewable():
                return
            if win.tk.call("tk", "windowingsystem") == "win32":
                entry.focus_force()
            else:
                entry.focus_set()
        def on_map(event):
            if event.widget is win:
                win.unbind("<Map>", binding)
                win.after_idle(focus_search)
        binding = win.bind("<Map>", on_map, add="+")
    country.heading_label.configure(cursor="hand2")
    country.heading_label.bind("<Button-1>",find_country)
    root.bind("<Control-f>",find_country)
    toggles={}
    checks=ttk.Frame(panel)
    checks.pack(fill="x",pady=6)
    for key,label in (("fixed_exit","Фиксированный выход Tor"),("preview_enabled","Проверка до подключения"),("automatic_updates","Автопроверка обновлений")):
        toggles[key]=tk.BooleanVar(value=cfg[key])
        ttk.Checkbutton(checks,text=label,variable=toggles[key]).grid(
            row=int(key=="automatic_updates"),column=int(key=="preview_enabled"),sticky="w")
    if not cfg["strict_privacy"]:
        def fill_protocols():
            menu.delete(0,"end")
            code=country.get().split()[0].lower()
            choices=settings_ui.protocols(current_stats(),"" if code=="авто" else code)
            for key,label in choices:
                menu.add_radiobutton(label=label,value=key,variable=protocol)
            if not choices:menu.add_command(label="Сначала выберите страну Авто",state="disabled")
        advanced=ttk.Menubutton(checks,text="Дополнительно · Протокол VPN")
        menu=tk.Menu(advanced,tearoff=False,postcommand=fill_protocols)
        advanced.configure(menu=menu)
        advanced.grid(row=1,column=1,sticky="w")
        if selected_mode()=="tor":advanced.configure(state="disabled")
    def save():
        if hasattr(app,"mode") and app.children and network()!=app.mode:
            raise ValueError("Сначала отключите соединение")
        code=country.get().split()[0].lower()
        values=dict(profile_mode=cfg["profile_mode"] if cfg["strict_privacy"] else selected_mode(),strategy=selected_strategy(),refresh_minutes=int(minutes.get()),
                    exit_country="" if code=="авто" else code,**{k:v.get() for k,v in toggles.items()})
        changes={k:v for k,v in values.items() if cfg[k]!=v}
        settings_ui.write_values(app.config,cfg,changes)
        cfg.update(changes)
        if hasattr(app,"mode"):app.mode=network()
        error.set("Сохранено · применяется при подключении")
    def switch():
        if app.children:app.stop()
        else:app.start()
    def current_policy():
        checks=getattr(app,"checks",None)
        return getattr(checks,"policy",cfg)
    def rotate():
        if app.children:
            if resources.profile_options(current_policy(),folder):(folder/"next").touch()
            else:app.change_exit()
    def choose_zip(importing):
        if not importing and cfg["strict_privacy"]:
            raise ValueError("Экспорт отключён в строгом режиме")
        path=filedialog.askopenfilename() if importing else filedialog.asksaveasfilename(defaultextension=".zip")
        if not path:return
        from pathlib import Path
        if importing:
            new=resources.merge_import(cfg["imported_links"],Path(path))
            if new==cfg["imported_links"]:
                error.set("Все серверы уже в списке")
                return
            settings_ui.write_value(app.config,"imported_links",cfg["imported_links"],new)
            cfg["imported_links"]=new
            if app.children:settings_ui.notify_import(folder,resources.settings(app.config))
        else:
            import shutil
            archive=resources.public_archive(folder,resources.settings(app.config))
            with archive.open("rb") as source,open(path,"xb") as target:
                shutil.copyfileobj(source,target)
        error.set("Готово")
    save_row=ttk.Frame(panel)
    save_row.pack(fill="x")
    button(save_row,"Сохранить","save")
    button(save_row,"Проверить обновления","check")
    def updates(vpn=False):
        if vpn and cfg["strict_privacy"]:
            error.set("Проверки VPN скрыты в строгом режиме")
            return
        win=tk.Toplevel(root)
        title="Проверки VPN" if vpn else "Обновления"
        win.title(title)
        win.geometry("780x440")
        header=ttk.Frame(win)
        header.pack(fill="x",padx=10,pady=8)
        ttk.Label(header,text=title+" · последние 12 часов").pack(side="left")
        search=tk.StringVar()
        status=tk.StringVar()
        def copy_log(event=None):
            lines=settings_ui.filter_checks(history,search.get(),share=True) if vpn else history
            if lines:
                root.clipboard_clear()
                root.clipboard_append("\n".join(lines))
                status.set(f"Скопировано строк без адресов серверов · {len(lines)}" if vpn else "Обновления скопированы")
            else:
                status.set("Нет строк для копирования")
            return "break"
        ttk.Button(header,text="Копировать проверки VPN" if vpn else "Копировать обновления",command=copy_log).pack(side="right")
        if not vpn:
            ttk.Button(header,text="Проверки VPN",command=lambda:updates(True)).pack(side="right",padx=8)
        else:
            bar=ttk.Frame(win)
            bar.pack(fill="x",padx=10,pady=(0,6))
            ttk.Label(bar,text="Поиск по ID, адресу, протоколу или причине").pack(side="left")
            ttk.Entry(bar,textvariable=search).pack(side="left",expand=True,fill="x",padx=(8,0))
            status.set("При копировании скрываем адреса серверов и берём до 50 последних строк")
        ttk.Label(win,textvariable=status).pack(side="bottom",anchor="w",padx=10,pady=4)
        scroll=ttk.Scrollbar(win,orient="vertical")
        scroll.pack(side="right",fill="y")
        text=tk.Text(win,state="disabled",wrap="word",padx=8,pady=8,yscrollcommand=scroll.set,exportselection=False)
        scroll.configure(command=text.yview)
        text.pack(fill="both",expand=True)
        if vpn:
            text.bind("<<Copy>>",copy_log)
        win.bind("<Escape>",lambda event:win.destroy())
        last=None
        history=[]
        def render(*_):
            nonlocal last
            lines=settings_ui.filter_checks(history,search.get()) if vpn else history
            if not lines:
                lines=["Ничего не найдено" if search.get().strip() else "Проверок VPN пока нет" if vpn else "Обновлений пока нет"]
            if lines!=last:
                first,end=text.yview()
                text.configure(state="normal")
                text.delete("1.0",tk.END)
                if vpn:
                    def display_check(line):
                        detail,_,endpoint=line.partition(" | сервер=")
                        return ((endpoint+"\n") if endpoint else "")+detail.replace(" | ","\n  ")
                    text.insert("1.0","\n\n".join(map(display_check,lines)))
                else:
                    text.insert("1.0","\n".join(lines))
                text.configure(state="disabled")
                text.yview_moveto(1.0 if last is None or end>=.999 else first)
                last=lines
        if vpn:
            trace=search.trace_add("write",render)
            def release(event):
                if event.widget is win:
                    search.trace_remove("write",trace)
            win.bind("<Destroy>",release)
        def refresh():
            nonlocal history
            if not win.winfo_exists():return
            history=preview.vpn_checks() if vpn else preview.updates()
            render()
            win.after(2000,refresh)
        refresh()
    ttk.Button(save_row,text="Обновления",command=updates).pack(side="left",fill="x",expand=True,padx=2)
    ttk.Separator(panel).pack(fill="x",pady=10)
    progress_text=tk.StringVar()
    ttk.Label(panel,textvariable=progress_text,wraplength=490).pack(anchor="w")
    def rankings():
        if cfg["strict_privacy"]:
            error.set("Рейтинг прокси отключён в строгом режиме")
            return
        win=tk.Toplevel(root)
        win.title("Рейтинг и источники")
        win.geometry("840x460")
        summary=tk.StringVar()
        ttk.Label(win,textvariable=summary,wraplength=650).pack()
        def copy_checks():
            lines=settings_ui.filter_checks(preview.vpn_checks(),share=True)
            if lines:
                root.clipboard_clear()
                root.clipboard_append("\n".join(lines))
            summary.set("Проверки скопированы" if lines else "Пока нет проверок VPN")
        ttk.Button(win,text="Копировать проверки VPN",command=copy_checks).pack()
        table=ttk.Frame(win)
        table.pack(fill="both",expand=True)
        box=ttk.Treeview(table,columns=("country","protocol","ms","speed","stability","ip","source"),show="headings")
        for key,title,width in zip(box["columns"],("Страна","Протокол","мс","кбит/с","Стабильность","IP","Источник"),(65,95,60,80,115,210,130)):
            box.heading(key,text=title)
            box.column(key,width=width)
        scroll=ttk.Scrollbar(table,orient="vertical",command=box.yview)
        scroll.pack(side="right",fill="y")
        box.configure(yscrollcommand=scroll.set)
        box.pack(fill="both",expand=True)
        last=None
        report={}
        sources=""
        def update():
            nonlocal last,report,sources
            if not win.winfo_exists():return
            try:stamp=(folder/"routes.json").stat().st_mtime_ns
            except OSError:stamp=0
            if last!=stamp:
                last=stamp
                report=settings_ui.read_report(folder)
                sources=" · ".join(f"{key} {n}" for key,n in (report.get("Sources") or {}).items())
                selected=box.selection()
                position=box.yview()[0]
                flags={rule.split(":",1)[1]:rule.split(":",1)[0]+" " for rule in cfg["route_rules"] if ":" in rule}
                box.delete(*box.get_children())
                for r in report.get("Servers") or []:
                    ident=r["ID"]
                    if box.exists(ident):continue
                    flag=flags.get(ident,"")
                    box.insert("","end",iid=ident,values=(r["Country"] or "Без страны",flag+r["Protocol"].upper(),r["MS"],r.get("SpeedKbps") or "—",str(r.get("Stability",0))+"%" if r.get("SpeedKbps") else "—",r["IP"],r.get("Source","—")))
                box.yview_moveto(position)
                if selected and box.exists(selected[0]):box.selection_set(selected[0])
            progress=report
            try:
                path=folder/"progress.json"
                if path.stat().st_mtime_ns>=stamp:
                    value=json.loads(path.read_text())
                    if isinstance(value,dict):progress=value
            except (OSError,ValueError):pass
            summary.set(resources.progress_text(progress).replace(" · Без страны","\nБез страны")+"    "+sources)
            win.after(1000,update)
        def rule(action):
            nonlocal last
            if action!="all" and not box.selection():return
            rules=[] if action=="all" else settings_ui.change_rule(cfg["route_rules"],box.selection()[0],action)
            try:settings_ui.write_value(app.config,"route_rules",cfg["route_rules"],rules)
            except (ValueError,OSError) as exc:
                messagebox.showerror("Plastun",str(exc))
                return
            cfg["route_rules"]=rules
            last=None
            error.set("Правила применятся при следующем подключении")
        for name,action in (("Закрепить","pin"),("Избранное","favorite"),("Блокировать","block"),("Сбросить","reset"),("Сбросить правила","all")):
            ttk.Button(win,text=name,command=lambda a=action:rule(a)).pack(side="left")
        update()
    row=ttk.Frame(panel)
    row.pack(fill="x")
    ttk.Button(row,text="Рейтинг и источники",command=rankings).pack(side="left",expand=True,fill="x")
    ttk.Button(row,text="Обновить списки",command=lambda:events.put("refresh")).pack(side="left",expand=True,fill="x")
    def personal():
        win=tk.Toplevel(root)
        win.title("Личные серверы · одна ссылка на строку")
        edit=tk.Text(win,width=58,height=12)
        edit.insert("1.0","\n".join(cfg["proxy_links"]))
        edit.pack()
        def commit():
            new=list(dict.fromkeys(x.strip() for x in edit.get("1.0","end").splitlines() if x.strip()))
            try:settings_ui.write_value(app.config,"proxy_links",cfg["proxy_links"],new)
            except (ValueError,OSError) as exc:
                messagebox.showerror("Plastun",str(exc))
                return
            cfg["proxy_links"]=new
            win.destroy()
        ttk.Button(win,text="Сохранить",command=commit).pack()
    files=ttk.Frame(panel)
    files.pack(fill="x",pady=4)
    ttk.Button(files,text="Личные серверы",command=personal).pack(side="left",expand=True,fill="x")
    button(files,"Импорт ZIP","import")
    button(files,"Экспорт ZIP","export")
    ttk.Label(panel,textvariable=error,wraplength=490).pack(anchor="w")
    root.update_idletasks()
    root.minsize(max(530,root.winfo_reqwidth()),root.winfo_reqheight())
    tray=None
    if os.name=="nt":
        import tray_win
        tray=tray_win.start(events)
    root.protocol("WM_DELETE_WINDOW",lambda:events.put("hide" if tray and tray.visible else "quit"))
    pending=None
    def tick():
        nonlocal pending
        try:
            if pending:
                if not pending.done():return
                last=pending
                pending=None
                last.result()
            active=bool(app.children)
            preview.sync(app.config,active)
            if preview.policy.get("proxy_links") is not None:cfg["proxy_links"]=preview.policy["proxy_links"]
            progress=""
            if (current_policy().get("profile_mode") if active else selected_mode()) in ("mixed","tor") and not cfg["strict_privacy"]:
                try:
                    import time
                    live=folder/"tor-live.json"
                    if 0<=time.time()-live.stat().st_mtime<90:
                        progress=json.loads(live.read_text(encoding="utf-8"))["text"]
                except (OSError,ValueError,KeyError,TypeError):pass
            if not active and resources.profile_options(cfg,folder,True):
                progress=resources.profile_progress(folder,True).removeprefix(" · ")
            progress_text.set(progress.replace(" · Без страны","\nБез страны"))
            rotate_button.configure(state="normal" if active else "disabled")
            connect.configure(text="Отключить" if active else "Подключить")
            using_vpn=active and resources.profile_options(current_policy(),folder)
            text=resources.profile_status(folder) if using_vpn else app.exit_label
            if using_vpn:
                text=text.replace(" · Проверено ","\nПроверено ").replace(" · Без страны · ","\nБез страны · ")
            ready=(" | IP " in text and not text.startswith("Ограниченное соединение")) if using_vpn else text and text!="Подключение…" and not text.startswith("Проверка")
            state.set((("Подключено · "+text) if ready else (text if using_vpn else "Подключение…")) if active else "Отключено")
            if preview.url:
                url=preview.url
                preview.url=preview.message=""
                if tray and tray.visible:tray.notify("Доступна "+url.split("/")[-1],"Plastun")
                if messagebox.askyesno("Plastun","Открыть обновление "+url.split("/")[-1]+"?"):webbrowser.open(url)
            action=events.get_nowait() if not events.empty() else ""
            if action=="quit":root.quit();return
            if action=="show":root.deiconify();root.lift()
            if action=="hide":root.withdraw()
            if action=="save":save()
            if action in ("import","export"):choose_zip(action=="import")
            if action=="refresh":
                if not resources.profile_options(cfg,folder):
                    raise ValueError("В этом режиме нет списка прокси")
                folder.mkdir(parents=True,exist_ok=True)
                (folder/"refresh").touch()
                error.set("Обновление списков запрошено")
            if action=="check":
                error.set("Проверка обновлений…")
                preview.check(manual=True)
            if not preview.checking and error.get()=="Проверка обновлений…":error.set(preview.message)
            if action=="switch" and not active:save();preview.close();preview.signature=None
            pending=pool.submit({"switch":switch,"rotate":rotate}.get(action,app.tick))
        except Exception as exc:error.set(str(exc))
        finally:root.after(300,tick)
    if hidden and tray:
        root.withdraw()
        root.after(4000,lambda:None if tray.visible else root.deiconify())
    try:
        tick()
        root.mainloop()
    finally:
        preview.close()
        pool.shutdown(wait=True)
        if tray:tray.stop()
        root.destroy()
