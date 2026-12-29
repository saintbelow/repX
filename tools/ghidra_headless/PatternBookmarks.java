// Turns on the "Bookmark Functions" option of Ghidra's function-start pattern
// analyzers before auto-analysis, so PrintFunctions.java can tell which
// functions the patterns made. Run by tools/make_fstart_fixtures.sh as an
// analyzeHeadless pre-script; a development tool, not part of repX.
//@category repX
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class PatternBookmarks extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Options o = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String name : o.getOptionNames()) {
			if (name.startsWith("Function Start Search") && name.endsWith("Bookmark Functions")) {
				o.setBoolean(name, true);
				println("set " + name);
			}
		}
	}
}
