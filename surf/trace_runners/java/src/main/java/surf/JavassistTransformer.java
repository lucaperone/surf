package surf;

import javassist.CannotCompileException;
import javassist.ClassPool;
import javassist.CtBehavior;
import javassist.CtClass;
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

  private final List<String> filters;

  public JavassistTransformer(List<String> filters) {
    this.filters = filters;
  }

  @Override
  public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
      ProtectionDomain protectionDomain, byte[] classfileBuffer) throws IllegalClassFormatException {

    String normalizedClassName = className.replace('/', '.');

    if (shouldInstrument(normalizedClassName)) {
      try {
        return enhanceClass(normalizedClassName, classfileBuffer);
      } catch (Exception e) {
        System.err.println(
            "[JavassistTransformer] ERROR: Could not instrument " + normalizedClassName + ": " + e.getMessage());
        e.printStackTrace(System.err);
      }
    }
    return classfileBuffer;
  }

  private boolean shouldInstrument(String className) {
    if (className.startsWith("surf.") ||
        className.startsWith("javassist.") ||
        className.startsWith("com.fasterxml.jackson.")) {
      return false;
    }

    boolean isJdkClass = className.startsWith("java.") ||
        className.startsWith("javax.") ||
        className.startsWith("sun.") ||
        className.startsWith("com.sun.") ||
        className.startsWith("jdk.");

    Predicate<String> classNameMatchesFilter = filter -> {
      try {
        return Pattern.compile(filter).matcher(className).find();
      } catch (java.util.regex.PatternSyntaxException e) {
        System.err.println("[JavassistTransformer] WARNING: Invalid regex pattern in filters: '" + filter + "'");
        return false;
      }
    };

    if (filters.isEmpty()) {
      return !isJdkClass; // Default behavior: Instrument non-JDK classes if no filters are provided
    }

    return filters.stream().anyMatch(classNameMatchesFilter);
  }

  private byte[] enhanceClass(String className, byte[] originalBytes)
      throws IOException, CannotCompileException, NotFoundException {
    System.err.println("[JavassistTransformer] Instrumenting class: " + className);
    ClassPool pool = ClassPool.getDefault();
    CtClass ctClass = pool.makeClass(new ByteArrayInputStream(originalBytes));

    if (ctClass.isInterface()) {
      return originalBytes;
    }

    for (CtBehavior behavior : ctClass.getDeclaredBehaviors()) {
      // Filter out abstract methods, constructors, and static initializers
      if (!Modifier.isAbstract(behavior.getModifiers()) && !behavior.isEmpty()) {
        enhanceMethod(behavior);
      }
    }
    return ctClass.toBytecode();
  }

  private void enhanceMethod(CtBehavior method) throws CannotCompileException {
    String className = method.getDeclaringClass().getName();
    String methodName = method.getName();
    String signature = method.getSignature();

    // Escape strings for insertion into Java code
    String escapedClassName = "\"" + className + "\"";
    String escapedMethodName = "\"" + methodName.replace("\"", "\\\"") + "\"";
    String escapedSignature = "\"" + signature.replace("\"", "\\\"") + "\"";

    String insertBeforeCode = String.format("surf.TracerRecorder.recordEntry(%s, %s, %s);",
        escapedClassName, escapedMethodName, escapedSignature);

    try {
      method.insertBefore(insertBeforeCode);
    } catch (CannotCompileException e) {
      System.err.println(
          "[JavassistTransformer] WARN: Cannot instrument method " + methodName + ". Reason: " + e.getMessage());
      // This can happen for some complex methods or synthetics, often safe to ignore.
    }
  }
}