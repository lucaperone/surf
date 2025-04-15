package surf;

import java.nio.file.Path;
import java.nio.file.Paths;

public class AgentConfig {

    private String outputFile = "java_trace.json";
    private String filtersFile = null;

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
                    } else if ("filtersFile".equalsIgnoreCase(key) && !value.isEmpty()) { // New check
                        this.filtersFile = value;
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

    // New getter for the filters file path
    public String getFiltersFile() {
        return filtersFile;
    }

    // Method to get Path object, handles null
    public Path getFiltersFilePath() {
        return (this.filtersFile != null) ? Paths.get(this.filtersFile) : null;
    }

    @Override
    public String toString() {
        return "AgentConfig{" +
                "outputFile='" + outputFile + '\'' +
                ", filtersFile='" + filtersFile + '\'' +
                '}';
    }
}