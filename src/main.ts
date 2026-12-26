import { app, type XmppApp } from "./app";
import { renderApp } from "./ui/app";

// Export app instance for UI access
declare global {
  interface Window {
    xmppApp: XmppApp;
  }
}

window.xmppApp = app;

// Initial render
renderApp(app);
