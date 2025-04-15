package surf;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path; // Import Path
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.lang.management.ManagementFactory; // Import ManagementFactory

/**
 * Static class responsible for recording method calls and writing the trace
 * file.
 */
public class TracerRecorder {

    private static AgentConfig config = null; // Set by TraceAgent.premain
    // Use a thread-safe Set suitable for high concurrency from multiple
    // instrumented threads
    private static final Set<String> calledMethods = ConcurrentHashMap.newKeySet();
    private static String pid = "unknown_pid"; // Store PID

    public static void setConfig(AgentConfig agentConfig) {
        config = agentConfig;
        // Get PID early
        try {
            pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
        } catch (Exception e) {
            System.err.println("[TracerRecorder] Warning: Could not determine PID. Using default 'unknown_pid'. "
                    + e.getMessage());
        }
        // Log config for debugging (agent output goes to stderr usually)
        System.err.println("[TracerRecorder] Configured: " + config + " | PID: " + pid);
    }

    /**
     * Records the entry of a method. Called by the injected bytecode advice.
     * 
     * @param className       Fully qualified class name.
     * @param methodName      Method name.
     * @param methodSignature JVM method signature (e.g., "(Ljava/lang/String;I)V").
     */
    public static void recordEntry(String className, String methodName, String methodSignature) {
        if (className == null || methodName == null || methodSignature == null)
            return;

        // Construct the unique method identifier
        String methodId = className + "." + methodName + methodSignature;
        calledMethods.add(methodId);

        // Optional: Log calls as they happen (VERY verbose, use for debugging only)
        // System.err.println("[TracerRecorder PID: " + pid + "] Call recorded: " +
        // methodId);
    }

    /**
     * Creates a PID-specific filename based on the original configured path.
     * Example: /path/to/trace.json -> /path/to/trace_12345.json
     */
    private static Path getPidSpecificOutputPath(String originalPath) {
        Path path = Paths.get(originalPath);
        String originalFilename = path.getFileName().toString();
        String baseName;
        String extension = "";

        int dotIndex = originalFilename.lastIndexOf('.');
        if (dotIndex > 0 && dotIndex < originalFilename.length() - 1) {
            baseName = originalFilename.substring(0, dotIndex);
            extension = originalFilename.substring(dotIndex); // Includes the dot
        } else {
            baseName = originalFilename; // No extension
        }

        String pidFilename = baseName + "_" + pid + extension;
        return path.getParent() != null ? path.getParent().resolve(pidFilename) : Paths.get(pidFilename);
    }

    /**
     * Writes the collected method identifiers to the configured output file (with
     * PID suffix).
     * Typically called from a JVM shutdown hook.
     */
    public static void writeTraceToFile() {
        if (config == null) {
            System.err
                    .println("[TracerRecorder PID: " + pid + "] Error: Agent config not set. Cannot write trace file.");
            return;
        }
        String originalOutputFile = config.getOutputFile();
        if (originalOutputFile == null || originalOutputFile.trim().isEmpty()) {
            System.err.println("[TracerRecorder PID: " + pid + "] Error: Output file path is not configured.");
            return;
        }

        // Generate PID-specific path
        Path pidOutputPath = getPidSpecificOutputPath(originalOutputFile);
        String pidOutputFilePath = pidOutputPath.toString();

        // Sort methods for consistent output
        Set<String> sortedMethods = new TreeSet<>(calledMethods); // Use TreeSet for sorting

        if (sortedMethods.isEmpty()) {
            System.err.println("[TracerRecorder PID: " + pid
                    + "] No methods recorded, skipping writing empty trace file: " + pidOutputFilePath);
            return;
        }

        System.err.println("[TracerRecorder PID: " + pid + "] Writing " + sortedMethods.size()
                + " unique method calls to " + pidOutputFilePath);

        // Manually create JSON array string to avoid adding JSON library dependency
        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("[\n");
        boolean first = true;
        for (String methodId : sortedMethods) {
            if (!first) {
                jsonBuilder.append(",\n");
            }
            // Escape backslashes and quotes in the method ID for valid JSON string
            String escapedMethodId = methodId.replace("\\", "\\\\").replace("\"", "\\\"");
            jsonBuilder.append("  \"").append(escapedMethodId).append("\"");
            first = false;
        }
        jsonBuilder.append("\n]");

        try (BufferedWriter writer = Files.newBufferedWriter(pidOutputPath, // Use PID-specific path
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            writer.write(jsonBuilder.toString());
            System.err.println("[TracerRecorder PID: " + pid + "] Successfully wrote trace file: " + pidOutputFilePath);
        } catch (IOException e) {
            System.err.println("[TracerRecorder PID: " + pid + "] Error writing trace file '" + pidOutputFilePath
                    + "': " + e.getMessage());
            e.printStackTrace(System.err);
        } catch (Exception e) {
            System.err.println(
                    "[TracerRecorder PID: " + pid + "] Unexpected error writing trace file: " + e.getMessage());
            e.printStackTrace(System.err);
        }
    }

    /**
     * Helper to build a JVM method signature string from a Method object.
     * Example: (Ljava/lang/String;I)V for void myMethod(String s, int i)
     */
    public static String buildSignature(Method method) {
        StringBuilder sb = new StringBuilder();
        sb.append("(");
        for (Parameter param : method.getParameters()) {
            sb.append(getDescriptor(param.getType()));
        }
        sb.append(")");
        sb.append(getDescriptor(method.getReturnType()));
        return sb.toString();
    }

    /** Helper to get JVM type descriptor for a class. */
    private static String getDescriptor(Class<?> c) {
        if (c.isPrimitive()) {
            if (c == byte.class)
                return "B";
            if (c == char.class)
                return "C";
            if (c == double.class)
                return "D";
            if (c == float.class)
                return "F";
            if (c == int.class)
                return "I";
            if (c == long.class)
                return "J";
            if (c == short.class)
                return "S";
            if (c == boolean.class)
                return "Z";
            if (c == void.class)
                return "V";
            throw new RuntimeException("Unrecognized primitive type: " + c.getName());
        } else if (c.isArray()) {
            return "[" + getDescriptor(c.getComponentType());
        } else {
            return "L" + c.getName().replace('.', '/') + ";";
        }
    }
}