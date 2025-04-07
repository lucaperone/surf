package surf.trace_runners.java;

import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.security.ProtectionDomain;

/**
 * Implements ClassFileTransformer using Byte Buddy's AgentBuilder
 * to instrument methods matching the configured filters.
 */
public class MethodTraceTransformer implements AgentBuilder.Transformer {

    private final AgentConfig config;

    public MethodTraceTransformer(AgentConfig config) {
        this.config = config;
    }

    /**
     * Byte Buddy's transformation method.
     */
    @Override
    public DynamicType.Builder<?> transform(DynamicType.Builder<?> builder,
                                            TypeDescription typeDescription,
                                            ClassLoader classLoader,
                                            JavaModule module,
                                            ProtectionDomain protectionDomain)
    {
        // Apply tracing advice to methods that are:
        // - Not constructors (<init>)
        // - Not static initializers (<clinit>)
        // - Not abstract
        // - Not native
        // - Potentially add more filters (e.g., not bridges, not synthetic)
        return builder.visit(
            Advice.to(TracingAdvice.class)
                  .on(ElementMatchers.isMethod()
                      .and(ElementMatchers.not(ElementMatchers.isConstructor()))
                      .and(ElementMatchers.not(ElementMatchers.isTypeInitializer()))
                      .and(ElementMatchers.not(ElementMatchers.isAbstract()))
                      .and(ElementMatchers.not(ElementMatchers.isNative()))
                      // Add more specific matchers if needed
                  )
        );
    }

    // Note: The selection of WHICH classes get passed to this transform method
    // is handled in the TraceAgent.premain using AgentBuilder's type matching.
}