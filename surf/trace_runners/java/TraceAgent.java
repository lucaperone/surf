package surf.trace_runners.java;

import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

/**
 * The main Java Agent class. Contains the premain method entry point.
 */
public class TraceAgent {

    /**
     * JVM hook to dynamically change bytecode, specified in MANIFEST.MF.
     *
     * @param agentArgs Agent command line arguments.
     * @param inst      Instrumentation instance.
     */
    public static void premain(String agentArgs, Instrumentation inst) {
        System.err.println("[TraceAgent] Initializing TraceAgent...");
        System.err.println("[TraceAgent] Agent arguments: " + (agentArgs == null ? "None" : agentArgs));

        // 1. Parse arguments
        final AgentConfig config = new AgentConfig(agentArgs);
        TracerRecorder.setConfig(config); // Make config available to recorder

        // 2. Setup Byte Buddy AgentBuilder
        new AgentBuilder.Default()
            // Select classes to instrument based on config filters
            .type(typeMatcher(config))
            // Apply the transformation using MethodTraceTransformer
            .transform(new MethodTraceTransformer(config))
            // Optional: Add listeners for debugging transformation process
            .with(AgentBuilder.Listener.StreamWriting.toSystemError().withErrorsOnly())
            .with(AgentBuilder.Listener.StreamWriting.toSystemError().withTransformationsOnly())
            // Install the agent
            .installOn(inst);

        // 3. Register shutdown hook (already done within TracerRecorder via setConfig potentially,
        // but doing it here ensures it happens after config is parsed and set)
         Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.err.println("[TraceAgent] JVM shutting down hook triggered. Writing trace...");
            TracerRecorder.writeTraceToFile();
            System.err.println("[TraceAgent] Trace write attempt finished.");
         }));

        System.err.println("[TraceAgent] Agent initialized successfully.");
    }

     /**
     * Creates a Byte Buddy ElementMatcher to select classes based on filter prefixes.
     */
    private static AgentBuilder.RawMatcher typeMatcher(AgentConfig config) {
        return new AgentBuilder.RawMatcher() {
            @Override
            public boolean matches(TypeDescription typeDescription, ClassLoader classLoader, JavaModule module, Class<?> classBeingRedefined, ProtectionDomain protectionDomain) {
                String className = typeDescription.getName();

                // Basic exclusions: Never instrument agent's own classes or Byte Buddy classes
                if (className.startsWith("surf.traceagent.") || className.startsWith("net.bytebuddy.")) {
                    return false;
                }

                // Exclude common noisy JDK packages unless explicitly requested by a filter
                // This list might need refinement
                boolean isJdkClass = className.startsWith("java.") ||
                                     className.startsWith("javax.") ||
                                     className.startsWith("sun.") ||
                                     className.startsWith("com.sun.") ||
                                     className.startsWith("jdk.");

                if (isJdkClass) {
                    // Only include JDK class if it specifically matches a filter prefix
                    return config.hasFilters() && config.getFilterPrefixes().stream().anyMatch(className::startsWith);
                }

                // If no filters are provided, instrument non-JDK/non-Agent classes?
                // Let's stick to the logic in AgentConfig: only instrument if filters match.
                // return !isJdkClass; // Uncomment to instrument all non-JDK if no filters

                // If filters ARE provided, check if class matches
                if (config.hasFilters()) {
                    return config.getFilterPrefixes().stream().anyMatch(className::startsWith);
                }

                // Default: If no filters provided, don't instrument anything else
                return false;
            }
        };
    }
}