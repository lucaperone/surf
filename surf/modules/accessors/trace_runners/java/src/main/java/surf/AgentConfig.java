package surf;

import java.nio.file.Path;
import java.nio.file.Paths;

public class AgentConfig {

    private String outputFile = "java_trace.json";
    private String filtersFile = null;
    private boolean debug = false; // New field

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
                    } else if ("filtersFile".equalsIgnoreCase(key) && !value.isEmpty()) {
                        this.filtersFile = value;
                    } else if ("debug".equalsIgnoreCase(key)) {
                        this.debug = "true".equalsIgnoreCase(value);
                    }
                }
            }
        }
        if (this.outputFile == null || this.outputFile.trim().isEmpty()) {
            this.outputFile = "java_trace.json";
        }
    }

    public String getOutputFile() {
        return outputFile;
    }

    public String getFiltersFile() {
        return filtersFile;
    }

    public Path getFiltersFilePath() {
        return (this.filtersFile != null) ? Paths.get(this.filtersFile) : null;
    }

    public boolean isDebug() {
        return debug;
    }

    @Override
    public String toString() {
        return "AgentConfig{" +
                "outputFile='" + outputFile + '\'' +
                ", filtersFile='" + filtersFile + '\'' +
                ", debug=" + debug +
                '}';
    }
}