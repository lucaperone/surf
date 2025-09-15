package surf;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

public class FusionAgent {

  public static void premain(String agentArgs, Instrumentation inst) {
    System.err.println("[FusionAgent] Initializing...");
    System.err.println("[FusionAgent] Agent arguments: " + (agentArgs == null ? "None" : agentArgs));

    try {
      final AgentConfig config = new AgentConfig(agentArgs);
      TracerRecorder.setConfig(config);

      List<String> loadedFilters = loadFilters(config);

      inst.addTransformer(new JavassistTransformer(config, loadedFilters));

      Runtime.getRuntime().addShutdownHook(new Thread(() -> {
        System.err.println("[FusionAgent] JVM shutting down. Writing trace...");
        TracerRecorder.writeTraceToFile();
        System.err.println("[FusionAgent] Trace write attempt finished.");
      }));

      System.err.println("[FusionAgent] Agent initialized successfully.");
    } catch (Exception e) {
      System.err.println(
          "[FusionAgent] FATAL ERROR during agent initialization: " + e.getClass().getName() + ": " + e.getMessage());
      e.printStackTrace(System.err);
      throw new RuntimeException("Agent initialization failed", e);
    }
  }

  private static List<String> loadFilters(AgentConfig config) {
    Path filtersFilePath = config.getFiltersFilePath();
    if (filtersFilePath != null) {
      try {
        if (Files.exists(filtersFilePath)) {
          ObjectMapper mapper = new ObjectMapper();
          List<String> filters = mapper.readValue(filtersFilePath.toFile(), new TypeReference<List<String>>() {
          });
          System.err
              .println("[FusionAgent] Successfully loaded " + filters.size() + " filters from " + filtersFilePath);
          return filters;
        } else {
          System.err.println("[FusionAgent] WARNING: Filters file not found: " + filtersFilePath);
        }
      } catch (Exception e) {
        System.err
            .println("[FusionAgent] ERROR: Failed to parse filters file '" + filtersFilePath + "': " + e.getMessage());
      }
    } else {
      System.err.println("[FusionAgent] No filters file specified.");
    }
    return Collections.emptyList();
  }
}