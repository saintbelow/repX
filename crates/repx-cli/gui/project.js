// A project's home: its name, its folder and its files, with a way to add
// more. It shows on the opening screen while a project has nothing open, and
// as a panel beside the code.
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const day = (secs) => (secs ? new Date(secs * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "");

export class ProjectHome {
  /** `ui` gives: project(), add(), open(hash), remove(hash, title), rename(), close(). */
  constructor(ui) { this.ui = ui; }

  /** Draw into `box`. */
  render(box) {
    const p = this.ui.project();
    if (!p) { box.replaceChildren(el("p", "dim pad", "No project is open. File ▸ New project makes one.")); return; }
    const button = (label, pic, act, primary) => { const b = el("button", "rx-key" + (primary ? " primary" : ""), icon(pic), label); b.type = "button"; b.addEventListener("click", act); return b; };
    const rows = p.files.map((f) => {
      const open = el("button", "go", clean(f.title));
      open.addEventListener("click", () => this.ui.open(f.hash));
      const remove = el("button", "dock-x on", "×");
      remove.title = `Remove ${clean(f.title)} from the project`;
      remove.addEventListener("click", () => this.ui.remove(f.hash, f.title));
      return el("tr", f.hash === p.active ? "here" : "", el("td", "", icon(f.hash === p.active ? "read" : "file"), " ", open), el("td", "mono dim", f.hash.slice(2)), el("td", "dim", day(f.added)), el("td", "", remove));
    });
    box.replaceChildren(
      el("div", "ph-head", icon("project"), el("div", "", el("h2", "", clean(p.name)), el("p", "mono dim", clean(p.dir)))),
      el("div", "actions", button("Add files…", "file.plus", () => this.ui.add(), true), button("Rename…", "rename", () => this.ui.rename()), button("Close project", "close", () => this.ui.close())),
      p.files.length
        ? el("table", "ph-files", el("thead", "", el("tr", "", el("th", "", "File"), el("th", "", "Hash"), el("th", "", "Added"), el("th", ""))), el("tbody", "", ...rows))
        : el("p", "ph-empty", "This project has no files yet. Add programs, libraries or object files: each is copied into the project's folder, and everything you work out about it is kept there too."),
      el("p", "dim", `${p.files.length} file${p.files.length === 1 ? "" : "s"}. Copy the folder to share the project.`));
  }
}
