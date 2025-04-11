package surf;

import java.util.ArrayList;
import java.util.List;

/**
 * Simple configuration holder for the TraceAgent.
 * Parses arguments passed via the -javaagent command line.
 * Example args:
 * "outputFile=/path/to/trace.json,filter=com.mypackage,filter=org.another.prefix"
 */
public class AgentConfig {

    private String outputFile = "java_trace.json"; // Default output file name
    private final List<String> filters = new ArrayList<>();

    public AgentConfig(String agentArgs) {
        if (agentArgs != null && !agentArgs.trim().isEmpty()) {
            String[] options = agentArgs.split(",");
            for (String option : options) {
                String[] parts = option.trim().split("=", 2);
                if (parts.length == 2) {
                    String key = parts[0].trim();
                    String value = parts[1].trim();
                    if ("outputFile".equalsIgnoreCase(key) && !value.isEmpty()) {
                        this.outputFile = value;
                    } else if ("filter".equalsIgnoreCase(key) && !value.isEmpty()) {
                        // Ensure filters end with '.' to avoid partial matches like 'com.my' matching
                        // 'com.myother'
                        // Or handle this matching logic more carefully later.
                        // For simplicity now, just add the prefix.
                        this.filters.add(value);
                    }
                }
            }
        }
        // Ensure default output file if not specified
        if (this.outputFile == null || this.outputFile.trim().isEmpty()) {
            this.outputFile = "java_trace.json";
        }
    }

    public String getOutputFile() {
        return outputFile;
    }

    public List<String> getFilters() {
        return filters;
    }

    public boolean hasFilters() {
        return !filters.isEmpty();
    }

    // Check if a given class name should be considered for instrumentation based on
    // filters
    public boolean shouldInstrumentClass(String className) {
        if (!hasFilters()) {
            // If no filters, potentially instrument everything non-JDK/non-Agent?
            // For simplicity, let's require filters for now to avoid instrumenting too
            // much.
            // Or, default to instrumenting project code (requires knowing project structure
            // - hard for agent)
            // Let's default to NOT instrumenting if no filters are provided. User must
            // specify.
            // Alternatively, instrument ONLY if filters are provided and match.
            return false; // Default: Don't instrument if no filters specified
        }
        // Check if class name starts with any of the filter prefixes
        for (String prefix : filters) {
            if (className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return "AgentConfig{" +
                "outputFile='" + outputFile + '\'' +
                ", filters=" + filters +
                '}';
    }
}