package surf;

import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.ProtectionDomain;
import java.util.Collections; // For empty list
import java.util.List;
import java.util.function.Predicate;
import java.util.regex.Pattern;
// Example using Jackson for JSON parsing (add dependency to pom.xml)
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import net.bytebuddy.ClassFileVersion;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.utility.JavaModule;

public class TraceAgent {

    private static List<String> loadedFilters = Collections.emptyList(); // Store loaded filters

    public static void premain(String agentArgs, Instrumentation inst) {
        System.err.println("[TraceAgent] Initializing TraceAgent...");
        System.err.println("[TraceAgent] Agent arguments: " + (agentArgs == null ? "None" : agentArgs));

        // 1. Parse arguments
        final AgentConfig config = new AgentConfig(agentArgs);
        TracerRecorder.setConfig(config);

        // --- Load Filters from JSON ---
        Path filtersFilePath = config.getFiltersFilePath();
        if (filtersFilePath != null) {
            try {
                if (Files.exists(filtersFilePath)) {
                    // Example using Jackson (ensure dependency is added)
                    ObjectMapper mapper = new ObjectMapper();
                    loadedFilters = mapper.readValue(filtersFilePath.toFile(), new TypeReference<List<String>>() {
                    });
                    System.err.println("[TraceAgent] Successfully loaded " + loadedFilters.size() + " filters from "
                            + filtersFilePath);
                } else {
                    System.err
                            .println("[TraceAgent] WARNING: Filters file specified but not found: " + filtersFilePath);
                }
            } catch (Exception e) {
                System.err.println("[TraceAgent] ERROR: Failed to read or parse filters file '" + filtersFilePath
                        + "': " + e.getMessage());
                // Decide if you want to proceed without filters or halt.
                // loadedFilters will remain emptyList.
            }
        } else {
            System.err.println("[TraceAgent] No filters file specified in agent arguments.");
        }
        // --- End Load Filters ---

        // 2. Setup Byte Buddy AgentBuilder (Pass loadedFilters to typeMatcher)
        new AgentBuilder.Default()
                .type(typeMatcher(loadedFilters)) // Pass the loaded list
                .transform(new MethodTraceTransformer(config))
                // .with(AgentBuilder.Listener.StreamWriting.toSystemError().withErrorsOnly())
                // .with(AgentBuilder.Listener.StreamWriting.toSystemError().withTransformationsOnly())
                .installOn(inst);

        // 3. Register shutdown hook (remains the same)
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.err.println("[TraceAgent] JVM shutting down hook triggered. Writing trace...");
            TracerRecorder.writeTraceToFile();
            System.err.println("[TraceAgent] Trace write attempt finished.");
        }));

        System.err.println("[TraceAgent] Agent initialized successfully.");
    }

    private static AgentBuilder.RawMatcher typeMatcher(final List<String> filters) {
        return new AgentBuilder.RawMatcher() {
            @Override
            public boolean matches(TypeDescription typeDescription, ClassLoader classLoader, JavaModule module,
                    Class<?> classBeingRedefined, ProtectionDomain protectionDomain) {
                String className = typeDescription.getName();

                if (className.startsWith("surf.") || className.startsWith("net.bytebuddy.")) {
                    return false;
                }

                ClassFileVersion classFileVersion = typeDescription.getClassFileVersion();
                if (classFileVersion != null && classFileVersion.isLessThan(ClassFileVersion.JAVA_V7)) {
                    // System.err.println(
                    // "[TraceAgent] WARNING: Skipping instrumentation for class compiled with Java
                    // version < 7 ("
                    // + classFileVersion.getMajorVersion() + "): " + className);
                    return false;
                }

                boolean isJdkClass = className.startsWith("java.") ||
                        className.startsWith("javax.") ||
                        className.startsWith("sun.") ||
                        className.startsWith("com.sun.") ||
                        className.startsWith("jdk.");

                // Use the passed 'filters' list directly
                Predicate<String> classNameMatchesFilter = filter -> {
                    // Consider if you need regex or simple startsWith here
                    // Using regex as per original code:
                    try {
                        Pattern pattern = Pattern.compile(filter);
                        return pattern.matcher(className).find();
                    } catch (java.util.regex.PatternSyntaxException e) {
                        System.err.println("[TraceAgent] WARNING: Invalid regex pattern in filters file: '" + filter
                                + "'. Skipping this pattern.");
                        return false;
                    }
                };

                if (isJdkClass) {
                    // Only include JDK if it matches a filter from the list
                    return !filters.isEmpty() && filters.stream().anyMatch(classNameMatchesFilter);
                }

                // If filters ARE provided (list is not empty), check if class matches
                if (!filters.isEmpty()) {
                    return filters.stream().anyMatch(classNameMatchesFilter);
                }

                // If filters list is empty, decide default behavior (e.g., instrument nothing
                // non-JDK)
                boolean instrumentNonJdkWithoutFilters = false; // Set your desired default
                return instrumentNonJdkWithoutFilters; // Return false if no filters and not instrumenting by default
            }
        };
    }
}