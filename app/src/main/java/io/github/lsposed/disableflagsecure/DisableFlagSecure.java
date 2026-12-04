package io.github.lsposed.disableflagsecure;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.pm.ApplicationInfo;
import android.hardware.display.DisplayManager;
import android.net.Uri;
import android.os.Build;
import android.os.Process;
import android.util.Log;
import android.util.Pair;
import android.view.SurfaceControl;

import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;

import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.BiPredicate;

import io.github.libxposed.api.XposedModule;

@SuppressLint({"PrivateApi", "BlockedPrivateApi"})
public class DisableFlagSecure extends XposedModule {
    private static final String TAG = "DisableFlagSecure";
    private static final String SYSTEMUI = "com.android.systemui";
    private static final String MEDIA_PROVIDER_MODULE = "com.android.providers.media.module";
    private static final String MEDIA_PROVIDER = "com.android.providers.media";
    private static final String OPLUS_APPPLATFORM = "com.oplus.appplatform";
    private static final String OPLUS_SCREENSHOT = "com.oplus.screenshot";
    private static final String FLYME_SYSTEMUIEX = "com.flyme.systemuiex";
    private static final String MIUI_SCREENSHOT = "com.miui.screenshot";
    private static final String OPLUS_SCREENRECORDER = "com.oplus.screenrecorder";
    private static final int PER_USER_RANGE = 100000;
    private static final int FLAG_SCREENSHOT_SILENT = 1 << 29;
    private static final Set<String> SCREENSHOT_OWNER_PACKAGES = Set.of(
            OPLUS_SCREENSHOT,
            MIUI_SCREENSHOT,
            SYSTEMUI,
            "com.coloros.screenshot",
            "com.samsung.android.app.smartcapture",
            "com.huawei.screenrecorder",
            "com.hihonor.screenrecorder"
    );

    private static final ThreadLocal<Boolean> IS_SCREENSHOT_MEDIA_NOTIFY = new ThreadLocal<>();

    private static XposedModule module;
    private Pair<String, ClassLoader> param;
    private final Set<String> hookedIds = new HashSet<>();
    private final ConcurrentHashMap<Integer, Boolean> allowedObserverAppIdCache = new ConcurrentHashMap<>();
    private final Set<Class<?>> hookedFilesChangeListeners = Collections.newSetFromMap(new ConcurrentHashMap<>());

    @Override
    public void onModuleLoaded(@NonNull ModuleLoadedParam param) {
        module = this;
    }

    @Override
    public void onSystemServerStarting(@NonNull SystemServerStartingParam param) {
        var classLoader = param.getClassLoader();
        this.param = Pair.create("system", classLoader);
        try {
            deoptimizeSystemServer(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "deoptimize system server failed", t);
        }

        hookSystemServer(classLoader);
    }

    private void hookSystemServer(ClassLoader classLoader) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            // Screen record detection (V~Baklava)
            try {
                hookWindowManagerService(classLoader);
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook WindowManagerService failed", t);
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // Screenshot detection (U~Baklava)
            try {
                hookActivityTaskManagerService(classLoader);
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook ActivityTaskManagerService failed", t);
            }

            try {
                hookNotifyScreenshotListeners(classLoader);
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook notifyScreenshotListeners failed", t);
            }

            // Xiaomi HyperOS (U~Baklava)
            // OS2.0.300.1.WOCCNXM
            try {
                hookHyperOS(classLoader);
            } catch (ClassNotFoundException ignored) {
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook HyperOS failed", t);
            }
        }

        // Suppress MediaStore screenshot ContentObserver notifications for third-party apps
        try {
            hookContentService(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook ContentService failed", t);
        }

        // ScreenCapture in WindowManagerService (S~Baklava)
        try {
            hookScreenCapture(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook ScreenCapture failed", t);
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // Blackout permission check (S~T)
            try {
                hookActivityManagerService(classLoader);
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook ActivityManagerService failed", t);
            }
        }

        // WifiDisplay (S~Baklava) / OverlayDisplay (S~Baklava) / VirtualDisplay (U~Baklava)
        try {
            hookDisplayControl(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook DisplayControl failed", t);
        }

        // VirtualDisplay with MediaProjection (S~Baklava)
        try {
            hookVirtualDisplayAdapter(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook VirtualDisplayAdapter failed", t);
        }

        // OneUI
        try {
            hookScreenshotHardwareBuffer(classLoader);
        } catch (Throwable t) {
            if (!(t instanceof ClassNotFoundException)) {
                log(Log.ERROR, TAG, "hook ScreenshotHardwareBuffer failed", t);
            }
        }
        try {
            hookOneUI(classLoader);
        } catch (Throwable t) {
            if (!(t instanceof ClassNotFoundException)) {
                log(Log.ERROR, TAG, "hook OneUI failed", t);
            }
        }

        // secureLocked flag
        try {
            // Screenshot
            hookWindowState(classLoader);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook WindowState failed", t);
        }

        // oplus dumpsys
        // dumpsys window screenshot systemQuickTileScreenshotOut display_id=0
        try {
            hookOplus(classLoader);
        } catch (Throwable t) {
            if (!(t instanceof ClassNotFoundException)) {
                log(Log.ERROR, TAG, "hook Oplus failed", t);
            }
        }
    }

    @SuppressLint("PrivateApi")
    @Override
    public void onPackageReady(@NonNull PackageReadyParam param) {
        if (!param.isFirstPackage()) return;

        var classLoader = param.getClassLoader();
        var packageName = param.getPackageName();
        this.param = Pair.create(packageName, classLoader);
        hookPackage(packageName, classLoader);
    }

    private void hookPackage(String packageName, ClassLoader classLoader) {
        switch (packageName) {
            case OPLUS_SCREENSHOT:
                // Oplus Screenshot 15.0.0
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                    try {
                        hookOplusScreenCapture(classLoader);
                    } catch (Throwable t) {
                        if (!(t instanceof ClassNotFoundException)) {
                            log(Log.ERROR, TAG, "hook OplusScreenCapture failed", t);
                        }
                    }
                }
                try {
                    hookOplusHardwareBuffer(classLoader);
                } catch (Throwable t) {
                    if (!(t instanceof ClassNotFoundException)) {
                        log(Log.ERROR, TAG, "hook Oplus ScreenshotHardwareBuffer failed", t);
                    }
                }
            case FLYME_SYSTEMUIEX:
            case OPLUS_APPPLATFORM:
                // Flyme SystemUI Ext 10.3.0
                // OPlus AppPlatform 13.1.0 / 14.0.0
                try {
                    hookScreenshotHardwareBuffer(classLoader);
                } catch (Throwable t) {
                    if (!(t instanceof ClassNotFoundException)) {
                        log(Log.ERROR, TAG, "hook ScreenshotHardwareBuffer failed", t);
                    }
                }
            case SYSTEMUI:
            case MIUI_SCREENSHOT:
                if (OPLUS_APPPLATFORM.equals(packageName) || OPLUS_SCREENSHOT.equals(packageName) ||
                        Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    // ScreenCapture in App (S~T) (OPlus S~V)
                    // TODO: test Oplus Baklava
                    try {
                        hookScreenCapture(classLoader);
                    } catch (Throwable t) {
                        log(Log.ERROR, TAG, "hook ScreenCapture failed", t);
                    }
                }
                break;
            case OPLUS_SCREENRECORDER:
                try {
                    hookOplusHardwareBuffer(classLoader);
                } catch (Throwable t) {
                    if (!(t instanceof ClassNotFoundException)) {
                        log(Log.ERROR, TAG, "hook Oplus ScreenshotHardwareBuffer failed", t);
                    }
                }
                try {
                    hookOplusInfoMonitor(classLoader);
                } catch (Throwable t) {
                    if (!(t instanceof ClassNotFoundException)) {
                        log(Log.ERROR, TAG, "hook OplusInfoMonitor failed", t);
                    }
                }
                break;
            case MEDIA_PROVIDER_MODULE:
            case MEDIA_PROVIDER:
                try {
                    hookMediaProvider(classLoader);
                } catch (Throwable t) {
                    if (!(t instanceof ClassNotFoundException)) {
                        log(Log.ERROR, TAG, "hook MediaProvider failed", t);
                    }
                }
                break;
            default:
                try {
                    hookOnResume();
                } catch (Throwable ignored) {
                }
        }
    }

    @Override
    public boolean onHotReloading(@NonNull HotReloadingParam param) {
        param.setSavedInstanceState(this.param);
        return true;
    }

    @Override
    public void onHotReloaded(@NonNull HotReloadedParam param) {
        module = this;
        var isSystemServer = param.isSystemServer();
        if (param.getSavedInstanceState() instanceof Pair<?, ?> pair
                && pair.first instanceof String packageName
                && pair.second instanceof ClassLoader classLoader) {
            this.param = Pair.create(packageName, classLoader);
            try {
                if (isSystemServer) {
                    hookSystemServer(classLoader);
                } else {
                    hookPackage(packageName, classLoader);
                }
            } catch (Throwable tr) {
                log(Log.ERROR, TAG, "Hot reload failed", tr);
            }
        }
        param.getOldHookHandles().forEach(h -> {
            if (!hookedIds.contains(h.getId())) {
                h.unhook();
            }
        });
    }

    private void deoptimizeSystemServer(ClassLoader classLoader) throws ClassNotFoundException {
        deoptimizeMethods(
                classLoader.loadClass("com.android.server.wm.WindowStateAnimator"),
                "createSurfaceLocked");

        deoptimizeMethods(
                classLoader.loadClass("com.android.server.wm.WindowManagerService"),
                "relayoutWindow");

        for (int i = 0; i < 20; i++) {
            try {
                var clazz = classLoader.loadClass("com.android.server.wm.RootWindowContainer$$ExternalSyntheticLambda" + i);
                if (BiConsumer.class.isAssignableFrom(clazz)) {
                    deoptimizeMethods(clazz, "accept");
                }
            } catch (ClassNotFoundException ignored) {
            }
            try {
                var clazz = classLoader.loadClass("com.android.server.wm.DisplayContent$" + i);
                if (BiPredicate.class.isAssignableFrom(clazz)) {
                    deoptimizeMethods(clazz, "test");
                }
            } catch (ClassNotFoundException ignored) {
            }
        }
    }

    private void deoptimizeMethods(Class<?> clazz, String... names) {
        var list = Arrays.asList(names);
        Arrays.stream(clazz.getDeclaredMethods())
                .filter(method -> list.contains(method.getName()))
                .forEach(this::deoptimize);
    }

    private void hookWindowState(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var windowStateClazz = classLoader.loadClass("com.android.server.wm.WindowState");
        var systemServerCl = windowStateClazz.getClassLoader();
        var isSecureLockedMethod = windowStateClazz.getDeclaredMethod("isSecureLocked");
        hookE(isSecureLockedMethod).intercept(chain -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                var walker = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
                var match = walker.walk(frames -> frames
                        .anyMatch(frame -> frame.getDeclaringClass() != null &&
                                frame.getDeclaringClass().getClassLoader() == systemServerCl &&
                                (frame.getMethodName().equals("setInitialSurfaceControlProperties") ||
                                        frame.getMethodName().equals("createSurfaceLocked"))));
                if (match) return chain.proceed();
            } else {
                var stackTrace = new Throwable().getStackTrace();
                for (var frame : stackTrace) {
                    var name = frame.getMethodName();
                    try {
                        if ((name.equals("setInitialSurfaceControlProperties") ||
                                name.equals("createSurfaceLocked")) &&
                                classLoader.loadClass(frame.getClassName()).getClassLoader() == systemServerCl) {
                            return chain.proceed();
                        }
                    } catch (ClassNotFoundException ignored) {
                    }
                }
            }
            return false;
        });
    }

    private void hookScreenCapture(ClassLoader classLoader) throws ClassNotFoundException, NoSuchFieldException {
        Class<?> screenCaptureClazz;
        Class<?> captureArgsClazz;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA && Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1) {
            screenCaptureClazz = classLoader.loadClass("android.window.ScreenCaptureInternal");
            captureArgsClazz = classLoader.loadClass("android.window.ScreenCaptureInternal$CaptureArgs");
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            screenCaptureClazz = classLoader.loadClass("android.window.ScreenCapture");
            captureArgsClazz = classLoader.loadClass("android.window.ScreenCapture$CaptureArgs");
        } else {
            screenCaptureClazz = SurfaceControl.class;
            captureArgsClazz = classLoader.loadClass("android.view.SurfaceControl$CaptureArgs");
        }
        var captureSecureLayersField = captureArgsClazz.getDeclaredField(Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA &&
                Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1 ? "mSecureContentPolicy" : "mCaptureSecureLayers");
        captureSecureLayersField.setAccessible(true);
        Hooker hooker = chain -> {
            var captureArgs = chain.getArg(0);
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA &&
                        Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1) {
                    captureSecureLayersField.set(captureArgs, 1);
                } else {
                    captureSecureLayersField.set(captureArgs, true);
                }
            } catch (IllegalAccessException t) {
                module.log(Log.ERROR, TAG, "ScreenCaptureHooker failed", t);
            }
            return chain.proceed();
        };
        hookMethods(screenCaptureClazz, hooker, "nativeCaptureDisplay");
        hookMethods(screenCaptureClazz, hooker, "nativeCaptureLayers");
    }

    private void hookDisplayControl(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var displayControlClazz = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE ?
                classLoader.loadClass("com.android.server.display.DisplayControl") :
                SurfaceControl.class;
        var systemServerCl = displayControlClazz.getClassLoader();
        var method = displayControlClazz.getDeclaredMethod(
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM ?
                        "createVirtualDisplay" :
                        "createDisplay", String.class, boolean.class);
        hookE(method).intercept(chain -> {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                var stackTrace = new Throwable().getStackTrace();
                for (var frame : stackTrace) {
                    var name = frame.getMethodName();
                    try {
                        if (name.equals("createVirtualDisplayLocked") &&
                                classLoader.loadClass(frame.getClassName()).getClassLoader() == systemServerCl) {
                            return chain.proceed();
                        }
                    } catch (ClassNotFoundException ignored) {
                    }
                }
            }
            var args = chain.getArgs().toArray();
            args[1] = true;
            return chain.proceed(args);
        });
    }

    private void hookVirtualDisplayAdapter(ClassLoader classLoader) throws ClassNotFoundException {
        var displayControlClazz = classLoader.loadClass("com.android.server.display.VirtualDisplayAdapter");
        hookMethods(displayControlClazz, chain -> {
            var caller = (int) chain.getArg(2);
            if (caller >= 10000 && chain.getArg(1) == null) {
                // not os and not media projection
                return chain.proceed();
            }
            for (int i = 3; i < chain.getArgs().size(); i++) {
                var arg = chain.getArg(i);
                if (arg instanceof Integer flags) {
                    flags |= DisplayManager.VIRTUAL_DISPLAY_FLAG_SECURE;
                    var args = chain.getArgs().toArray();
                    args[i] = flags;
                    return chain.proceed(args);
                }
            }
            module.log(Log.WARN, TAG, "flag not found in CreateVirtualDisplayLockedHooker");
            return chain.proceed();
        }, "createVirtualDisplayLocked");
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private void hookActivityTaskManagerService(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var activityTaskManagerServiceClazz = classLoader.loadClass("com.android.server.wm.ActivityTaskManagerService");
        var iBinderClazz = classLoader.loadClass("android.os.IBinder");
        var iScreenCaptureObserverClazz = classLoader.loadClass("android.app.IScreenCaptureObserver");
        var method = activityTaskManagerServiceClazz.getDeclaredMethod("registerScreenCaptureObserver", iBinderClazz, iScreenCaptureObserverClazz);
        hookE(method).intercept(chain -> null);
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private void hookNotifyScreenshotListeners(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var windowManagerServiceClazz = classLoader.loadClass("com.android.server.wm.WindowManagerService");
        var method = windowManagerServiceClazz.getDeclaredMethod("notifyScreenshotListeners", int.class);
        hookE(method).intercept(chain -> Collections.emptyList());
    }

    private void hookContentService(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        try {
            var observerNodeClazz = classLoader.loadClass("com.android.server.content.ContentService$ObserverNode");
            deoptimizeMethods(observerNodeClazz, "collectMyObserversLocked");
        } catch (Throwable ignored) {
        }

        var contentServiceClazz = classLoader.loadClass("com.android.server.content.ContentService");
        for (var method : contentServiceClazz.getDeclaredMethods()) {
            if (!"notifyChange".equals(method.getName())) continue;
            var paramTypes = method.getParameterTypes();
            if (paramTypes.length >= 7
                    && paramTypes[0] == Uri[].class
                    && paramTypes[3] == int.class
                    && paramTypes[6] == String.class) {
                hookE(method).intercept(chain -> {
                    var callingPackage = (String) chain.getArg(6);
                    if (callingPackage != null && SCREENSHOT_OWNER_PACKAGES.contains(callingPackage)) {
                        var uris = (Uri[]) chain.getArg(0);
                        if (hasMediaUri(uris)) {
                            var args = chain.getArgs().toArray();
                            args[3] = ((int) args[3]) | FLAG_SCREENSHOT_SILENT;
                            return chain.proceed(args);
                        }
                    }
                    return chain.proceed();
                });
            }
        }

        var collectorClazz = classLoader.loadClass("com.android.server.content.ContentService$ObserverCollector");
        var iContentObserverClazz = classLoader.loadClass("android.database.IContentObserver");
        var collectMethod = collectorClazz.getDeclaredMethod(
                "collect",
                iContentObserverClazz,
                int.class,
                boolean.class,
                Uri.class,
                int.class,
                int.class);

        var localServicesClazz = classLoader.loadClass("com.android.server.LocalServices");
        var getServiceMethod = localServicesClazz.getDeclaredMethod("getService", Class.class);
        var pmInternalClazz = classLoader.loadClass("android.content.pm.PackageManagerInternal");
        Method getApplicationInfoLongMethod = null;
        Method getApplicationInfoIntMethod = null;
        try {
            getApplicationInfoLongMethod = pmInternalClazz.getMethod("getApplicationInfo", String.class, long.class, int.class, int.class);
        } catch (NoSuchMethodException ignored) {
            try {
                getApplicationInfoIntMethod = pmInternalClazz.getMethod("getApplicationInfo", String.class, int.class, int.class, int.class);
            } catch (NoSuchMethodException ignored2) {
            }
        }
        Method getPackagesForAppIdMethod = null;
        try {
            getPackagesForAppIdMethod = pmInternalClazz.getMethod("getPackagesForAppId", int.class);
        } catch (NoSuchMethodException ignored) {
        }
        Method getAndroidPkgNameMethod = null;
        try {
            var androidPkgClazz = classLoader.loadClass("com.android.server.pm.pkg.AndroidPackage");
            getAndroidPkgNameMethod = androidPkgClazz.getMethod("getPackageName");
        } catch (Throwable ignored) {
        }
        Method getNameForUidMethod = null;
        try {
            getNameForUidMethod = pmInternalClazz.getMethod("getNameForUid", int.class);
        } catch (NoSuchMethodException ignored) {
        }
        final var finalGetAppInfoLong = getApplicationInfoLongMethod;
        final var finalGetAppInfoInt = getApplicationInfoIntMethod;
        final var finalGetPackagesForAppId = getPackagesForAppIdMethod;
        final var finalGetAndroidPkgName = getAndroidPkgNameMethod;
        final var finalGetNameForUid = getNameForUidMethod;

        hookE(collectMethod).intercept(chain -> {
            var flags = (int) chain.getArg(4);
            if ((flags & FLAG_SCREENSHOT_SILENT) != 0) {
                var observerUid = (int) chain.getArg(1);
                if (!isAllowedScreenshotMediaObserverUid(
                        observerUid,
                        getServiceMethod,
                        pmInternalClazz,
                        finalGetAppInfoLong,
                        finalGetAppInfoInt,
                        finalGetPackagesForAppId,
                        finalGetAndroidPkgName,
                        finalGetNameForUid)) {
                    log(Log.INFO, TAG, "Blocked screenshot MediaStore notify for uid=" + observerUid + " uri=" + chain.getArg(3));
                    return null;
                }
                var args = chain.getArgs().toArray();
                args[4] = flags & ~FLAG_SCREENSHOT_SILENT;
                return chain.proceed(args);
            }
            return chain.proceed();
        });
        log(Log.INFO, TAG, "Hooked ContentService.notifyChange & ObserverCollector.collect");
    }

    private static boolean hasMediaUri(Uri[] uris) {
        if (uris == null) return false;
        for (var uri : uris) {
            if (uri != null && "media".equals(uri.getAuthority())) {
                return true;
            }
        }
        return false;
    }

    private boolean isAllowedScreenshotMediaObserverUid(
            int uid,
            Method getServiceMethod,
            Class<?> pmInternalClazz,
            Method getAppInfoLongMethod,
            Method getAppInfoIntMethod,
            Method getPackagesForAppIdMethod,
            Method getAndroidPkgNameMethod,
            Method getNameForUidMethod) {
        if (uid < 0) return true;
        int userId = uid / PER_USER_RANGE;
        int appId = uid % PER_USER_RANGE;
        if (appId < Process.FIRST_APPLICATION_UID) return true;

        var cached = allowedObserverAppIdCache.get(appId);
        if (cached != null) return cached;

        try {
            var pmInternal = getServiceMethod.invoke(null, pmInternalClazz);
            if (pmInternal == null) return true;

            boolean foundAnyPackage = false;
            boolean isSystem = false;

            if (getPackagesForAppIdMethod != null) {
                var pkgsObj = getPackagesForAppIdMethod.invoke(pmInternal, appId);
                if (pkgsObj instanceof List<?> pkgs && !pkgs.isEmpty()) {
                    for (var pkgObj : pkgs) {
                        String pkg = null;
                        if (pkgObj instanceof String s) {
                            pkg = s;
                        } else if (pkgObj != null && getAndroidPkgNameMethod != null) {
                            var nameObj = getAndroidPkgNameMethod.invoke(pkgObj);
                            if (nameObj instanceof String s) {
                                pkg = s;
                            }
                        }
                        if (pkg != null && !pkg.isEmpty()) {
                            foundAnyPackage = true;
                            if (isSystemAppPackage(pmInternal, pkg, userId, getAppInfoLongMethod, getAppInfoIntMethod)) {
                                isSystem = true;
                                break;
                            }
                        }
                    }
                }
            }

            if (!foundAnyPackage && getNameForUidMethod != null) {
                var nameObj = getNameForUidMethod.invoke(pmInternal, uid);
                if (nameObj instanceof String name && !name.isEmpty()) {
                    foundAnyPackage = true;
                    int colon = name.indexOf(':');
                    var pkg = colon > 0 ? name.substring(0, colon) : name;
                    isSystem = isSystemAppPackage(pmInternal, pkg, userId, getAppInfoLongMethod, getAppInfoIntMethod);
                }
            }

            if (!foundAnyPackage) return true;

            if (allowedObserverAppIdCache.size() > 512) {
                allowedObserverAppIdCache.clear();
            }
            allowedObserverAppIdCache.put(appId, isSystem);
            return isSystem;
        } catch (Throwable t) {
            log(Log.WARN, TAG, "Check observer uid failed for uid=" + uid, t);
            return true;
        }
    }

    private static boolean isSystemAppPackage(
            Object pmInternal,
            String pkg,
            int userId,
            Method getAppInfoLongMethod,
            Method getAppInfoIntMethod) throws Throwable {
        Object appInfoObj = null;
        if (getAppInfoLongMethod != null) {
            appInfoObj = getAppInfoLongMethod.invoke(pmInternal, pkg, 0L, Process.SYSTEM_UID, userId);
        } else if (getAppInfoIntMethod != null) {
            appInfoObj = getAppInfoIntMethod.invoke(pmInternal, pkg, 0, Process.SYSTEM_UID, userId);
        }
        if (appInfoObj instanceof ApplicationInfo appInfo) {
            return (appInfo.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        }
        return false;
    }

    private void hookMediaProvider(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var databaseHelperClazz = classLoader.loadClass("com.android.providers.media.DatabaseHelper");
        var onFilesChangeListenerClazz = classLoader.loadClass("com.android.providers.media.DatabaseHelper$OnFilesChangeListener");
        var fileRowClazz = classLoader.loadClass("com.android.providers.media.dao.FileRow");

        var getPathMethod = fileRowClazz.getDeclaredMethod("getPath");
        getPathMethod.setAccessible(true);
        var getOwnerPackageNameMethod = fileRowClazz.getDeclaredMethod("getOwnerPackageName");
        getOwnerPackageNameMethod.setAccessible(true);

        deoptimizeMethods(databaseHelperClazz, "notifyInsert", "notifyUpdate");

        var notifyChangeMethod = databaseHelperClazz.getDeclaredMethod("notifyChange", Uri.class, int.class);
        hookE(notifyChangeMethod).intercept(chain -> {
            if (Boolean.TRUE.equals(IS_SCREENSHOT_MEDIA_NOTIFY.get())) {
                var args = chain.getArgs().toArray();
                args[1] = ((int) args[1]) | FLAG_SCREENSHOT_SILENT;
                return chain.proceed(args);
            }
            return chain.proceed();
        });

        int hookedCount = 0;
        for (int i = 1; i <= 30; i++) {
            try {
                var candidate = classLoader.loadClass("com.android.providers.media.MediaProvider$" + i);
                if (onFilesChangeListenerClazz.isAssignableFrom(candidate)) {
                    if (hookFilesChangeListenerClass(candidate, getPathMethod, getOwnerPackageNameMethod)) {
                        hookedCount++;
                    }
                }
            } catch (ClassNotFoundException ignored) {
            }
        }

        for (var ctor : databaseHelperClazz.getDeclaredConstructors()) {
            var paramTypes = ctor.getParameterTypes();
            int listenerIdx = -1;
            for (int i = 0; i < paramTypes.length; i++) {
                if (onFilesChangeListenerClazz.isAssignableFrom(paramTypes[i])) {
                    listenerIdx = i;
                    break;
                }
            }
            if (listenerIdx >= 0) {
                final int idx = listenerIdx;
                hookE(ctor).intercept(chain -> {
                    var listener = chain.getArg(idx);
                    if (listener != null) {
                        hookFilesChangeListenerClass(listener.getClass(), getPathMethod, getOwnerPackageNameMethod);
                    }
                    return chain.proceed();
                });
            }
        }

        log(Log.INFO, TAG, "Hooked MediaProvider DatabaseHelper.notifyChange, listeners=" + hookedCount);
    }

    private boolean hookFilesChangeListenerClass(
            Class<?> listenerClazz,
            Method getPathMethod,
            Method getOwnerPackageNameMethod) {
        if (!hookedFilesChangeListeners.add(listenerClazz)) {
            return false;
        }
        boolean hookedAny = false;
        for (var method : listenerClazz.getDeclaredMethods()) {
            var name = method.getName();
            int paramCount = method.getParameterCount();
            if ("onInsert".equals(name) && paramCount == 2) {
                hookE(method).intercept(chain -> {
                    if (!isScreenshotFileRow(chain.getArg(1), getPathMethod, getOwnerPackageNameMethod)) {
                        return chain.proceed();
                    }
                    var prev = IS_SCREENSHOT_MEDIA_NOTIFY.get();
                    IS_SCREENSHOT_MEDIA_NOTIFY.set(Boolean.TRUE);
                    try {
                        return chain.proceed();
                    } finally {
                        if (prev == null) {
                            IS_SCREENSHOT_MEDIA_NOTIFY.remove();
                        } else {
                            IS_SCREENSHOT_MEDIA_NOTIFY.set(prev);
                        }
                    }
                });
                hookedAny = true;
            } else if ("onUpdate".equals(name) && paramCount == 3) {
                hookE(method).intercept(chain -> {
                    if (!isScreenshotFileRow(chain.getArg(2), getPathMethod, getOwnerPackageNameMethod)
                            && !isScreenshotFileRow(chain.getArg(1), getPathMethod, getOwnerPackageNameMethod)) {
                        return chain.proceed();
                    }
                    var prev = IS_SCREENSHOT_MEDIA_NOTIFY.get();
                    IS_SCREENSHOT_MEDIA_NOTIFY.set(Boolean.TRUE);
                    try {
                        return chain.proceed();
                    } finally {
                        if (prev == null) {
                            IS_SCREENSHOT_MEDIA_NOTIFY.remove();
                        } else {
                            IS_SCREENSHOT_MEDIA_NOTIFY.set(prev);
                        }
                    }
                });
                hookedAny = true;
            }
        }
        return hookedAny;
    }

    private static boolean isScreenshotFileRow(
            Object fileRow,
            Method getPathMethod,
            Method getOwnerPackageNameMethod) {
        if (fileRow == null) return false;
        try {
            var owner = (String) getOwnerPackageNameMethod.invoke(fileRow);
            if (owner != null && SCREENSHOT_OWNER_PACKAGES.contains(owner)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        try {
            var path = (String) getPathMethod.invoke(fileRow);
            if (path != null) {
                var lower = path.toLowerCase(Locale.ROOT);
                if (lower.contains("/screenshots/") || lower.contains("/screenshot/")) {
                    return true;
                }
                int slash = lower.lastIndexOf('/');
                var fileName = slash >= 0 ? lower.substring(slash + 1) : lower;
                if (fileName.startsWith("screenshot") || fileName.contains("-screenshot")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private void hookWindowManagerService(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var windowManagerServiceClazz = classLoader.loadClass("com.android.server.wm.WindowManagerService");
        var iScreenRecordingCallbackClazz = classLoader.loadClass("android.window.IScreenRecordingCallback");
        var method = windowManagerServiceClazz.getDeclaredMethod("registerScreenRecordingCallback", iScreenRecordingCallbackClazz);
        hookE(method).intercept(chain -> false);
    }

    private void hookActivityManagerService(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var activityTaskManagerServiceClazz = classLoader.loadClass("com.android.server.am.ActivityManagerService");
        var method = activityTaskManagerServiceClazz.getDeclaredMethod("checkPermission", String.class, int.class, int.class);
        hookE(method).intercept(chain -> {
            var permission = chain.getArg(0);
            if ("android.permission.CAPTURE_BLACKOUT_CONTENT".equals(permission)) {
                var args = chain.getArgs().toArray();
                args[0] = "android.permission.READ_FRAME_BUFFER";
                return chain.proceed(args);
            }
            return chain.proceed();
        });
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private void hookHyperOS(ClassLoader classLoader) throws ClassNotFoundException {
        var windowManagerServiceImplClazz = classLoader.loadClass("com.android.server.wm.WindowManagerServiceImpl");
        hookMethods(windowManagerServiceImplClazz, chain -> false, "notAllowCaptureDisplay");
    }

    private void hookScreenshotHardwareBuffer(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        Class<?> screenshotHardwareBufferClazz;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA && Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1) {
            screenshotHardwareBufferClazz = classLoader.loadClass("android.window.ScreenCaptureInternal$ScreenshotHardwareBuffer");
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            screenshotHardwareBufferClazz = classLoader.loadClass("android.window.ScreenCapture$ScreenshotHardwareBuffer");
        } else {
            screenshotHardwareBufferClazz = classLoader.loadClass("android.view.SurfaceControl$ScreenshotHardwareBuffer");
        }
        var method = screenshotHardwareBufferClazz.getDeclaredMethod("containsSecureLayers");
        hookE(method).intercept(chain -> false);
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private void hookOplusScreenCapture(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var oplusScreenCaptureClazz = classLoader.loadClass("com.oplus.screenshot.OplusScreenCapture$CaptureArgs$Builder");
        var method = oplusScreenCaptureClazz.getDeclaredMethod("setUid", long.class);
        hookE(method).intercept(chain -> {
            var args = chain.getArgs().toArray();
            args[0] = -1;
            return chain.proceed(args);
        });
    }

    private void hookOplus(ClassLoader classLoader) throws ClassNotFoundException {
        // caller: com.android.server.wm.OplusLongshotWindowDump#dumpWindows
        var longshotMainClazz = classLoader.loadClass("com.android.server.wm.OplusLongshotMainWindow");
        hookMethods(longshotMainClazz, chain -> false, "hasSecure");
    }

    private void hookOneUI(ClassLoader classLoader) throws ClassNotFoundException {
        var wmScreenshotControllerClazz = classLoader.loadClass("com.android.server.wm.WmScreenshotController");
        hookMethods(wmScreenshotControllerClazz, chain -> true, "canBeScreenshotTarget");
    }

    private void hookMethods(Class<?> clazz, Hooker hooker, String... names) {
        var list = Arrays.asList(names);
        Arrays.stream(clazz.getDeclaredMethods())
                .filter(method -> list.contains(method.getName()))
                .forEach(method -> hookE(method).intercept(hooker));
    }

    private HookBuilder hookE(Executable executable) {
        var builder = hook(executable);

        if (getApiVersion() >= 102) {
            var id = executable.toGenericString();
            builder.setId(id);
            hookedIds.add(id);
        }

        return builder;
    }

    private void hookOplusHardwareBuffer(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var clazz = classLoader.loadClass("com.oplus.screenshot.OplusScreenCapture$ScreenshotHardwareBuffer");
        var method = clazz.getDeclaredMethod("containsSecureLayers");
        hookE(method).intercept(chain -> false);
    }

    private void hookOplusInfoMonitor(ClassLoader classLoader) throws ClassNotFoundException, NoSuchMethodException {
        var oplusInfoMonitorClazz = classLoader.loadClass("com.oplus.display.OplusInfoMonitor");
        var listenerClazz = classLoader.loadClass("com.oplus.display.OplusInfoMonitor$OplusInfoMonitorListener");
        var method = oplusInfoMonitorClazz.getDeclaredMethod("registerSfEvent", listenerClazz, int.class, String.class);
        hookE(method).intercept(chain -> {
            var listener = chain.getArg(0);
            var tag = chain.getArg(2);
            if ("com.oplus.screenrecordersecure".equals(tag)
                    && listener != null
                    && listener.getClass().getName().startsWith("com.oplus.screenrecorder.")) {
                return null;
            }
            return chain.proceed();
        });
    }

    private void hookOnResume() throws NoSuchMethodException {
        var method = Activity.class.getDeclaredMethod("onResume");
        hookE(method).intercept(chain -> {
            var activity = (Activity) chain.getThisObject();
            new AlertDialog.Builder(activity)
                    .setTitle("Enable Screenshot")
                    .setMessage("Incorrect module usage, remove this app from scope.")
                    .setCancelable(false)
                    .setPositiveButton("OK", (dialog, which) -> System.exit(0))
                    .show();
            return chain.proceed();
        });
    }
}
