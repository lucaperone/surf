package surf.trace_runners.java;

import net.bytebuddy.asm.Advice;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * Byte Buddy Advice class. Code in the 'enter' method is injected
 * at the beginning of target methods by the MethodTraceTransformer.
 */
public class TracingAdvice {

    /**
     * Method executed before the original target method code.
     * @param method Information about the method being entered.
     */
    @Advice.OnMethodEnter(suppress = Throwable.class) // Suppress exceptions within advice
    public static void enter(@Advice.Origin Method method) {
        // Avoid tracing abstract methods (shouldn't happen often here, but safe)
        if (Modifier.isAbstract(method.getModifiers())) {
            return;
        }

        try {
            String className = method.getDeclaringClass().getName();
            String methodName = method.getName();
            // Build signature only once needed
            String signature = TracerRecorder.buildSignature(method);

            TracerRecorder.recordEntry(className, methodName, signature);
        } catch (Throwable t) {
             // Avoid crashing the application if tracing fails
             System.err.println("[TracingAdvice] Error recording method entry for " + method.getName() + ": " + t.getMessage());
             // t.printStackTrace(System.err); // More verbose debugging
        }
    }
}
