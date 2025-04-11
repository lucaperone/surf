package surf;

import net.bytebuddy.ClassFileVersion;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.utility.JavaModule;

import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.function.Predicate;
import java.util.regex.Pattern;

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

        // 3. Register shutdown hook (already done within TracerRecorder via setConfig
        // potentially,
        // but doing it here ensures it happens after config is parsed and set)
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.err.println("[TraceAgent] JVM shutting down hook triggered. Writing trace...");
            TracerRecorder.writeTraceToFile();
            System.err.println("[TraceAgent] Trace write attempt finished.");
        }));

        System.err.println("[TraceAgent] Agent initialized successfully.");
    }

    /**
     * Creates a Byte Buddy ElementMatcher to select classes based on filter
     * prefixes.
     */
    private static AgentBuilder.RawMatcher typeMatcher(AgentConfig config) {
        return new AgentBuilder.RawMatcher() {
            @Override
            public boolean matches(TypeDescription typeDescription, ClassLoader classLoader, JavaModule module,
                    Class<?> classBeingRedefined, ProtectionDomain protectionDomain) {
                String className = typeDescription.getName();

                // Basic exclusions: Never instrument agent's own classes or Byte Buddy classes
                if (className.startsWith("surf.") || className.startsWith("net.bytebuddy.")) {
                    return false;
                }

                // Get the class file version from the type description
                ClassFileVersion classFileVersion = typeDescription.getClassFileVersion();

                // Check if the version is known and less than Java 7 (version 51)
                if (classFileVersion != null && classFileVersion.isLessThan(ClassFileVersion.JAVA_V7)) {
                    // Log a warning and skip instrumentation for this class
                    System.err.println(
                            "[TraceAgent] WARNING: Skipping instrumentation for class compiled with Java version < 7 ("
                                    + classFileVersion.getMajorVersion() + "): " + className);
                    return false; // Do not match/instrument this class
                }

                // Exclude common noisy JDK packages unless explicitly requested by a filter
                boolean isJdkClass = className.startsWith("java.") ||
                        className.startsWith("javax.") ||
                        className.startsWith("sun.") ||
                        className.startsWith("com.sun.") ||
                        className.startsWith("jdk.");

                Predicate<String> classNameMatchesFilter = filter -> {
                    String regex = ".*" + filter.replace("*", ".*") + ".*";
                    Pattern pattern = Pattern.compile(regex);
                    // System.err.println("[TraceAgent] Filter regex: " + regex + " for class: " +
                    // className);
                    return pattern.matcher(className).matches();
                };

                if (isJdkClass) {
                    // Only include JDK class if it specifically matches a filter prefix
                    // (Note: This might still hit the Java version check above if a filter matches
                    // an old JDK class)
                    return config.hasFilters() && config.getFilters().stream().anyMatch(classNameMatchesFilter);
                }

                // If filters ARE provided, check if class matches
                if (config.hasFilters()) {
                    return config.getFilters().stream().anyMatch(classNameMatchesFilter);
                }

                boolean RETURN_ALL = false;

                return RETURN_ALL && !isJdkClass;
            }
        };
    }
}