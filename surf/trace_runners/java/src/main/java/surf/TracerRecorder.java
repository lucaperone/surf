package surf;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.lang.management.ManagementFactory;

public class TracerRecorder {

    private static AgentConfig config = null;
    private static final Set<String> calledMethods = ConcurrentHashMap.newKeySet();
    private static String pid = "unknown_pid";
    private static String instanceUuid = "unknown_uuid";

    public static void setConfig(AgentConfig agentConfig) {
        config = agentConfig;
        try {
            pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
        } catch (Exception e) {
            System.err.println("[TracerRecorder] Warning: Could not determine PID. " + e.getMessage());
        }
        instanceUuid = UUID.randomUUID().toString();
        System.err.println("[TracerRecorder] Configured: " + config + " | PID: " + pid + " | UUID: " + instanceUuid);
    }

    public static void recordEntry(String className, String methodName, String methodSignature) {
        if (className == null || methodName == null || methodSignature == null)
            return;
        String methodId = className + "." + methodName + methodSignature;
        calledMethods.add(methodId);
    }

    private static Path getUniqueOutputPath(String originalPath) {
        Path path = Paths.get(originalPath);
        String originalFilename = path.getFileName().toString();
        String baseName;
        String extension = "";

        int dotIndex = originalFilename.lastIndexOf('.');
        if (dotIndex > 0 && dotIndex < originalFilename.length() - 1) {
            baseName = originalFilename.substring(0, dotIndex);
            extension = originalFilename.substring(dotIndex);
        } else {
            baseName = originalFilename;
        }

        String uniqueFilename = baseName + "_" + pid + "_" + instanceUuid + extension;
        return path.getParent() != null ? path.getParent().resolve(uniqueFilename) : Paths.get(uniqueFilename);
    }

    public static void writeTraceToFile() {
        if (config == null) {
            System.err.println("[TracerRecorder] Error: Agent config not set.");
            return;
        }
        String originalOutputFile = config.getOutputFile();
        if (originalOutputFile == null || originalOutputFile.trim().isEmpty()) {
            System.err.println("[TracerRecorder] Error: Output file path is not configured.");
            return;
        }

        Path uniqueOutputPath = getUniqueOutputPath(originalOutputFile);
        Set<String> sortedMethods = new TreeSet<>(calledMethods);

        if (sortedMethods.isEmpty()) {
            System.err.println("[TracerRecorder] No methods recorded, skipping write for: " + uniqueOutputPath);
            return;
        }

        System.err.println(
                "[TracerRecorder] Writing " + sortedMethods.size() + " unique method calls to " + uniqueOutputPath);

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("[\n");
        boolean first = true;
        for (String methodId : sortedMethods) {
            if (!first) {
                jsonBuilder.append(",\n");
            }
            String escapedMethodId = methodId.replace("\\", "\\\\").replace("\"", "\\\"");
            jsonBuilder.append("  \"").append(escapedMethodId).append("\"");
            first = false;
        }
        jsonBuilder.append("\n]");

        try (BufferedWriter writer = Files.newBufferedWriter(uniqueOutputPath,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
            writer.write(jsonBuilder.toString());
            System.err.println("[TracerRecorder] Successfully wrote trace file: " + uniqueOutputPath);
        } catch (IOException e) {
            System.err
                    .println("[TracerRecorder] Error writing trace file '" + uniqueOutputPath + "': " + e.getMessage());
            e.printStackTrace(System.err);
        }
    }
}