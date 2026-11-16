import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler, NSMenuItemValidation {
    var window: NSWindow!
    var web: WKWebView!
    var process: Process?
    var homeURL: URL?
    var launching = true
    var busy = false
    var monitoring = false
    var hasSamples = false
    var modal = false
    var downloadNames: [ObjectIdentifier: String] = [:]
    var selectedView = "overview"
    let views = ["overview", "timeline", "share", "history", "evidence", "guide"]
    let titles = ["当前检查", "持续观察", "搜索与求助", "检查记录", "原始信息", "帮助与排查"]

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        makeMenu()
        window = NSWindow(contentRect: NSRect(x:0,y:0,width:1180,height:780), styleMask:[.titled,.closable,.miniaturizable,.resizable], backing:.buffered, defer:false)
        window.title = "网络观察"; window.minSize = NSSize(width:760,height:560); window.center()
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name:"netlens")
        config.userContentController.addUserScript(WKUserScript(source:"window.netlensNative=true;document.addEventListener('DOMContentLoaded',()=>document.documentElement.classList.add('native'));",injectionTime:.atDocumentStart,forMainFrameOnly:true))
        web = WKWebView(frame:window.contentView!.bounds, configuration:config)
        web.autoresizingMask = [.width,.height]; web.navigationDelegate = self; web.uiDelegate = self
        window.contentView = web; window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps:true)
        web.loadHTMLString("<html><meta charset='utf-8'><body style='background:#fff;color:#333;font:15px -apple-system;padding:48px'><p>正在启动本地服务…</p></body></html>", baseURL:nil)
        let root = Bundle.main.resourceURL!
        let backend = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/backend/netlens-backend")
        guard FileManager.default.isExecutableFile(atPath:backend.path) else { fail("应用内置运行环境缺失。请重新下载完整的网络观察.app，再打开；无需安装 Python。"); return }
        let p = Process(); p.executableURL = backend; p.arguments = ["serve"]
        p.currentDirectoryURL = root
        var env = ProcessInfo.processInfo.environment; env["PYTHONUNBUFFERED"] = "1"; p.environment = env
        let pipe = Pipe(); p.standardOutput = pipe
        let logs = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/NetworkLens")
        try? FileManager.default.createDirectory(at:logs, withIntermediateDirectories:true, attributes:[.posixPermissions:0o700])
        let log = logs.appendingPathComponent("launcher.log")
        FileManager.default.createFile(atPath:log.path, contents:nil, attributes:[.posixPermissions:0o600])
        p.standardError = try? FileHandle(forWritingTo:log)
        process = p
        p.terminationHandler = { [weak self] proc in DispatchQueue.main.async {
            guard let self else { return }
            if self.launching { self.fail("本地服务未能启动。请打开终端版查看错误，或检查 Library/Application Support/NetworkLens/launcher.log。") }
            else if proc.terminationStatus != 0 { self.fail("本地服务已退出。已完成的记录仍保留，请重新打开应用。") }
            else { NSApp.terminate(nil) }
        }}
        do { try p.run() } catch { fail("启动失败：\(error.localizedDescription)"); return }
        DispatchQueue.global().async { [weak self] in
            var data = Data()
            while data.count < 4096 {
                let chunk = pipe.fileHandleForReading.readData(ofLength:1)
                if chunk.isEmpty || chunk == Data([10]) { break }
                data.append(chunk)
            }
            guard let line = String(data:data,encoding:.utf8), let url = URL(string:line), url.host == "127.0.0.1" else { return }
            DispatchQueue.main.async { self?.launching = false; self?.homeURL = url; self?.web.load(URLRequest(url:url)) }
        }
        DispatchQueue.main.asyncAfter(deadline:.now()+15) { [weak self] in
            if self?.launching == true { self?.process?.terminate(); self?.fail("启动超过 15 秒。请查看终端版或 launcher.log。") }
        }
    }
    func makeMenu() {
        let menu = NSMenu(); NSApp.mainMenu = menu
        let appItem=NSMenuItem(); menu.addItem(appItem); let appMenu=NSMenu(); appItem.submenu=appMenu
        appMenu.addItem(withTitle:"退出网络观察",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        let editItem=NSMenuItem(); editItem.title="编辑"; menu.addItem(editItem);let edit=NSMenu(title:"编辑");editItem.submenu=edit
        for (title, action, key) in [("剪切","cut:","x"),("复制","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] { edit.addItem(withTitle:title,action:Selector(action),keyEquivalent:key) }
        let findItem=edit.addItem(withTitle:"查找…",action:#selector(menuCommand(_:)),keyEquivalent:"f");findItem.target=self;findItem.representedObject="find"
        let viewItem=NSMenuItem();viewItem.title="显示";menu.addItem(viewItem);let viewMenu=NSMenu(title:"显示");viewItem.submenu=viewMenu
        for (i,title) in titles.enumerated() { let item=viewMenu.addItem(withTitle:title,action:#selector(menuCommand(_:)),keyEquivalent:String(i+1));item.target=self;item.representedObject=views[i] }
        viewMenu.addItem(.separator())
        for (title,cmd,key) in [("放大","zoomIn","+"),("缩小","zoomOut","-"),("实际大小","resetZoom","0")] { let item=viewMenu.addItem(withTitle:title,action:#selector(menuCommand(_:)),keyEquivalent:key);item.target=self;item.representedObject=cmd }
        let toolItem=NSMenuItem();toolItem.title="检查";menu.addItem(toolItem);let tools=NSMenu(title:"检查");toolItem.submenu=tools
        for (title,cmd,key) in [("检查一次","collect","r"),("开始或停止观察","observe","m"),("检查设置…","settings",","),("搜索与求助…","export","e")] { let item=tools.addItem(withTitle:title,action:#selector(menuCommand(_:)),keyEquivalent:key);item.target=self;item.representedObject=cmd }
        tools.addItem(.separator())
        let terminal = tools.addItem(withTitle:"打开终端版",action:#selector(openTerminal),keyEquivalent:"");terminal.target=self
    }
    @objc func openTerminal() {
        guard let script=Bundle.main.resourceURL?.appendingPathComponent("网络观察-终端.command") else { return }
        NSWorkspace.shared.open(script)
    }
    @objc func menuCommand(_ sender:NSMenuItem) { command(sender.representedObject as? String ?? "") }
    func command(_ value:String) {
        if value == "zoomIn" { web.pageZoom=min(2.0,web.pageZoom+0.25);return }
        if value == "zoomOut" { web.pageZoom=max(0.75,web.pageZoom-0.25);return }
        if value == "resetZoom" { web.pageZoom=1;return }
        guard allowed(value) else { return }
        let json = String(data:try! JSONSerialization.data(withJSONObject:[value]),encoding:.utf8)!
        web.evaluateJavaScript("window.netlensCommand && window.netlensCommand(\(json)[0]);",completionHandler:nil)
    }
    func allowed(_ command:String)->Bool {
        if launching || modal { return false }
        if command == "collect" { return !busy && !monitoring }
        if command == "observe" { return monitoring || !busy }
        if command == "export" { return hasSamples }
        return true
    }
    func validateMenuItem(_ menuItem:NSMenuItem)->Bool { allowed(menuItem.representedObject as? String ?? "") }
    func userContentController(_ userContentController:WKUserContentController,didReceive message:WKScriptMessage) {
        guard message.frameInfo.isMainFrame, message.frameInfo.request.url?.host == "127.0.0.1",message.frameInfo.request.url?.port == homeURL?.port,let data=message.body as? [String:Any] else { return }
        busy=data["busy"] as? Bool ?? false;monitoring=data["monitoring"] as? Bool ?? false;hasSamples=data["hasSamples"] as? Bool ?? false;modal=data["modal"] as? Bool ?? false
        selectedView=data["view"] as? String ?? "overview"
        if let i=views.firstIndex(of:selectedView) {
            let context = data["contextTitle"] as? String ?? ""
            window.title="网络观察 · " + (context.isEmpty ? titles[i] : String(context.prefix(40)))
        }
    }
    func fail(_ text:String) { launching = false; let alert=NSAlert(); alert.messageText="网络观察暂时无法继续"; alert.informativeText=text; alert.runModal() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool { true }
    func applicationWillTerminate(_ notification:Notification) { process?.terminate() }
    func webView(_ webView:WKWebView, decidePolicyFor navigationAction:WKNavigationAction, decisionHandler:@escaping(WKNavigationActionPolicy)->Void) {
        if navigationAction.shouldPerformDownload { decisionHandler(.download); return }
        guard let url=navigationAction.request.url else { decisionHandler(.cancel); return }
        if url.scheme == "about" || (url.host == "127.0.0.1" && url.port == homeURL?.port) { decisionHandler(.allow) }
        else { if url.scheme == "https" || url.scheme == "http" { NSWorkspace.shared.open(url) }; decisionHandler(.cancel) }
    }
    func webView(_ webView:WKWebView, createWebViewWith configuration:WKWebViewConfiguration, for navigationAction:WKNavigationAction, windowFeatures:WKWindowFeatures)->WKWebView? {
        if navigationAction.targetFrame == nil, let url=navigationAction.request.url,
           url.scheme == "https" || url.scheme == "http" { NSWorkspace.shared.open(url) }
        return nil
    }
    func webView(_ webView:WKWebView, navigationAction:WKNavigationAction, didBecome download:WKDownload) { download.delegate=self }
    func webView(_ webView:WKWebView, navigationResponse:WKNavigationResponse, didBecome download:WKDownload) { download.delegate=self }
    func download(_ download:WKDownload, decideDestinationUsing response:URLResponse, suggestedFilename:String, completionHandler:@escaping(URL?)->Void) {
        let panel=NSSavePanel(); panel.nameFieldStringValue=suggestedFilename; panel.beginSheetModal(for:window) { result in
            if result == .OK, let url=panel.url { self.downloadNames[ObjectIdentifier(download)]=url.lastPathComponent;completionHandler(url) }
            else { self.downloadStatus("cancelled", "");completionHandler(nil) }
        }
    }
    func downloadStatus(_ status:String,_ filename:String) {
        let json=String(data:try! JSONSerialization.data(withJSONObject:[status,filename]),encoding:.utf8)!
        web.evaluateJavaScript("window.netlensDownloadStatus && window.netlensDownloadStatus(...\(json));",completionHandler:nil)
    }
    func downloadDidFinish(_ download:WKDownload) { downloadStatus("saved",downloadNames.removeValue(forKey:ObjectIdentifier(download)) ?? "求助包") }
    func download(_ download:WKDownload,didFailWithError error:Error,resumeData:Data?) {
        guard downloadNames.removeValue(forKey:ObjectIdentifier(download)) != nil else { return }
        downloadStatus("failed",error.localizedDescription)
    }
    func webView(_ webView:WKWebView, runJavaScriptConfirmPanelWithMessage message:String, initiatedByFrame frame:WKFrameInfo, completionHandler:@escaping(Bool)->Void) { let a=NSAlert(); a.messageText=message; a.addButton(withTitle:"确定"); a.addButton(withTitle:"取消"); completionHandler(a.runModal() == .alertFirstButtonReturn) }
    func webView(_ webView:WKWebView, runJavaScriptAlertPanelWithMessage message:String, initiatedByFrame frame:WKFrameInfo, completionHandler:@escaping()->Void) { let a=NSAlert(); a.messageText=message; a.runModal(); completionHandler() }
}
let delegate = AppDelegate()
NSApplication.shared.delegate = delegate
NSApplication.shared.run()
