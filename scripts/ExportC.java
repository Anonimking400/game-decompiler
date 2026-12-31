// Ekspor semua fungsi menjadi pseudo-C
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;

public class ExportC extends GhidraScript {
    public void run() throws Exception {
        if (getScriptArgs().length > 1) {
            var entry = toAddr(getScriptArgs()[1]);
            disassemble(entry);
            createFunction(entry, "entry");
            analyzeChanges(currentProgram);
        }
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter w = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                if (r.decompileCompleted()) w.println(r.getDecompiledFunction().getC());
            }
        }
        d.dispose();
    }
}
