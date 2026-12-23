// Prints, after Ghidra's auto-analysis, every function's entry point and
// the functions Ghidra's function-start pattern search created (its
// analysis bookmarks), for checking repX's port of that search. Run by
// tools/make_fstart_fixtures.sh through analyzeHeadless; a development tool,
// not part of repX.
//
// Output lines:
//   language <id> <compiler>
//   imagebase <hex address>
//   function <hex address>
//   pattern <hex address>      a "Function Start Search" bookmark
//   noreturn <name>            a function (or import) that never returns
//@category repX
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.*;

public class PrintFunctions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		println("language " + currentProgram.getLanguageID() + " " +
			currentProgram.getCompilerSpec().getCompilerSpecID());
		StringBuilder out = new StringBuilder();
		out.append("language " + currentProgram.getLanguageID() + " " +
			currentProgram.getCompilerSpec().getCompilerSpecID() + "\n");
		out.append("imagebase " + Long.toHexString(currentProgram.getImageBase().getOffset()) + "\n");
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.isExternal() || f.isThunk() && f.getBody().getNumAddresses() == 0) {
				continue;
			}
			out.append("function " + Long.toHexString(f.getEntryPoint().getOffset()) + "\n");
		}
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.hasNoReturn()) {
				out.append("noreturn " + f.getName() + "\n");
			}
		}
		for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
			if (f.hasNoReturn()) {
				out.append("noreturn " + f.getName() + "\n");
			}
		}
		Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (b.getCategory().contains("Function Start Search")) {
				out.append("pattern " + Long.toHexString(b.getAddress().getOffset()) + " " +
					b.getCategory().replace(' ', '_') + "\n");
			}
		}
		String path = System.getProperty("repx.out");
		if (path == null) {
			path = getScriptArgs().length > 0 ? getScriptArgs()[0] : null;
		}
		if (path != null) {
			java.nio.file.Files.writeString(java.nio.file.Path.of(path), out.toString());
		}
		else {
			print(out.toString());
		}
	}
}
