package surf;

import javassist.CannotCompileException;
import javassist.ClassPool;
import javassist.CtBehavior;
import javassist.CtClass;
import javassist.LoaderClassPath;
import javassist.Modifier;
import javassist.NotFoundException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.security.ProtectionDomain;
import java.util.List;
import java.util.function.Predicate;
import java.util.regex.Pattern;

public class JavassistTransformer implements ClassFileTransformer {

  private final AgentConfig config;
  private final List<String> filters;

  public JavassistTransformer(AgentConfig config, List<String> filters) {
    this.config = config;
    this.filters = filters;
  }

  @Override
  public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
      ProtectionDomain protectionDomain, byte[] classfileBuffer) throws IllegalClassFormatException {
    String normalizedClassName = className.replace('/', '.');
    if (shouldInstrument(normalizedClassName)) {
      try {
        return enhanceClass(normalizedClassName, classfileBuffer, loader);
      } catch (Exception e) {
        System.err.println(
            "[JavassistTransformer] ERROR: Could not instrument " + normalizedClassName + ": " + e.getClass().getName()
                + ": " + e.getMessage());
        e.printStackTrace(System.err);
        // Return original bytecode instead of causing JVM crash
        return classfileBuffer;
      } catch (Throwable t) {
        System.err.println(
            "[JavassistTransformer] FATAL ERROR: Could not instrument " + normalizedClassName + ": "
                + t.getClass().getName() + ": " + t.getMessage());
        t.printStackTrace(System.err);
        // Return original bytecode instead of causing JVM crash
        return classfileBuffer;
      }
    }
    return classfileBuffer;
  }

  private boolean shouldInstrument(String className) {
    // Always exclude our own classes and dependencies
    if (className.startsWith("surf.") ||
        className.startsWith("javassist.") ||
        className.startsWith("com.fasterxml.jackson.")) {
      return false;
    }

    // Always exclude JDK classes - these should never be instrumented
    boolean isJdkClass = className.startsWith("java.") || className.startsWith("javax.") ||
        className.startsWith("sun.") || className.startsWith("com.sun.") ||
        className.startsWith("jdk.");

    if (isJdkClass) {
      return false;
    }

    Predicate<String> classNameMatchesFilter = filter -> {
      try {
        return Pattern.compile(filter).matcher(className).find();
      } catch (java.util.regex.PatternSyntaxException e) {
        System.err.println("[JavassistTransformer] WARNING: Invalid regex pattern in filters: '" + filter + "'");
        return false;
      }
    };

    if (filters.isEmpty()) {
      return true; // Instrument all non-JDK classes if no filters specified
    }
    return filters.stream().anyMatch(classNameMatchesFilter);
  }

  private byte[] enhanceClass(String className, byte[] originalBytes, ClassLoader loader)
      throws IOException, CannotCompileException, NotFoundException {
    if (config.isDebug()) {
      System.err.println("[JavassistTransformer] Instrumenting class: " + className);
    }

    // Use a new ClassPool to avoid memory leaks in long-running apps
    ClassPool pool = new ClassPool(true);

    // Append the specific classloader that is loading the target class.
    // This gives Javassist visibility into the Surefire classloader.
    pool.appendClassPath(new LoaderClassPath(loader));

    CtClass ctClass = pool.makeClass(new ByteArrayInputStream(originalBytes));
    if (ctClass.isInterface()) {
      ctClass.detach();
      return originalBytes;
    }

    for (CtBehavior behavior : ctClass.getDeclaredBehaviors()) {
      if (!Modifier.isAbstract(behavior.getModifiers()) && !behavior.isEmpty()) {
        enhanceMethod(behavior);
      }
    }
    byte[] bytecode = ctClass.toBytecode();
    ctClass.detach();
    return bytecode;
  }

  private void enhanceMethod(CtBehavior method) {
    try {
      String className = method.getDeclaringClass().getName();
      String methodName = method.getName();
      String signature = method.getSignature();
      String escapedClassName = "\"" + className.replace("\"", "\\\"") + "\"";
      String escapedMethodName = "\"" + methodName.replace("\"", "\\\"") + "\"";
      String escapedSignature = "\"" + signature.replace("\"", "\\\"") + "\"";
      String insertBeforeCode = String.format("surf.TracerRecorder.recordEntry(%s, %s, %s);",
          escapedClassName, escapedMethodName, escapedSignature);
      method.insertBefore(insertBeforeCode);
    } catch (CannotCompileException e) {
      if (config.isDebug()) {
        System.err.println("[JavassistTransformer] WARN: Cannot instrument method " + method.getName() + " in "
            + method.getDeclaringClass().getName() + ". Reason: " + e.getMessage());
      }
    }
  }
}