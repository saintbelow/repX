// Appends the language and compiler Ghidra's loader chose for the imported
// program to a file: "<program name>\t<language id>\t<compiler id>". Run by
// tools/make_spec_fixtures.sh through analyzeHeadless; a development tool,
// not part of repX.
//@category repX
import ghidra.app.script.GhidraScript;
import java.nio.file.*;

public class PrintLanguage extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String line = currentProgram.getName() + "\t" + currentProgram.getLanguageID() + "\t" +
			currentProgram.getCompilerSpec().getCompilerSpecID() + "\n";
		Files.writeString(Path.of(getScriptArgs()[0]), line, StandardOpenOption.CREATE,
			StandardOpenOption.APPEND);
	}
}
