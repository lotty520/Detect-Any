package com.detectany.collectors.virtualenv

import android.content.Context
import android.content.pm.CrossProfileApps
import android.content.pm.LauncherApps
import android.os.Build
import android.os.Process
import android.os.UserHandle
import android.os.UserManager
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.UserEnvironment
import com.detectany.core.model.UserEnvironment.Basis
import com.detectany.core.model.UserEnvironment.Type

internal object UserEnvironmentProbe {
    fun read(context: Context): UserEnvironment {
        val self = Process.myUserHandle()
        val users = observe { context.getSystemService(UserManager::class.java) }
        val launcher = if (Build.VERSION.SDK_INT >= 35) observe {
            context.getSystemService(LauncherApps::class.java)
        } else null
        val installs = if (Build.VERSION.SDK_INT >= 28) observe {
            val service = context.getSystemService(CrossProfileApps::class.java) ?: return@observe null
            val targets = service.targetUserProfiles
            val systemUser = observe { UserHandle.getUserHandleForUid(Process.SYSTEM_UID) }
            installations(self, targets) { target ->
                val system = systemUser?.let { target == it }
                if (Build.VERSION.SDK_INT >= 35) {
                    classify(
                        system = system,
                        managed = observe { service.isManagedProfile(target) },
                        profile = observe { service.isProfile(target) },
                        typeName = observe { launcher?.getLauncherUserInfo(target)?.userType },
                    )
                } else classify(system = system)
            }
        } else null
        return sample(
            system = observe { users?.isSystemUser },
            managed = if (Build.VERSION.SDK_INT >= 30) observe { users?.isManagedProfile } else null,
            profile = if (Build.VERSION.SDK_INT >= 33) observe { users?.isProfile } else null,
            typeName = if (Build.VERSION.SDK_INT >= 35) observe {
                launcher?.getLauncherUserInfo(self)?.userType
            } else null,
            visible = observe { users?.userProfiles?.toSet()?.takeIf { self in it }?.size },
            installs = installs?.total,
            workInstalls = installs?.work,
            otherTypes = installs?.counts,
            // Legacy OEM hint only. A handle hash is not a user type or a stable user ID.
            legacyHint = self.hashCode() == 999,
        )
    }

    internal inline fun <T> observe(read: () -> T?): T? = try {
        read()
    } catch (_: RuntimeException) {
        null
    }

    internal data class Classification(val type: Type, val basis: Basis, val managed: Boolean?)
    internal data class Installations(val total: Int, val work: Int?, val counts: Map<Type, Int>)

    internal fun <T> installations(self: T, targets: List<T>, read: (T) -> Classification): Installations {
        val others = (targets.toSet() - self).map { handle ->
            observe { read(handle) } ?: Classification(Type.UNKNOWN, Basis.UNKNOWN, null)
        }
        val work = if (others.any { it.managed == null }) null else others.count { it.managed == true }
        return Installations(others.size, work, others.groupingBy { it.type }.eachCount())
    }

    internal fun sample(
        system: Boolean? = null, managed: Boolean? = null, profile: Boolean? = null,
        typeName: String? = null, visible: Int? = null, installs: Int? = null, legacyHint: Boolean = false,
        workInstalls: Int? = null,
        otherTypes: Map<Type, Int>? = null,
    ): UserEnvironment {
        val current = classify(system, managed, profile, typeName)
        return UserEnvironment(
            current.type, current.basis, system, profile, managed, visible, installs, legacyHint, workInstalls, otherTypes,
        )
    }

    internal fun classify(
        system: Boolean? = null, managed: Boolean? = null, profile: Boolean? = null, typeName: String? = null,
    ): Classification {
        // Full-user strings are AOSP user types. Never infer them from sequential numbers.
        val explicit = when (typeName) {
            UserManager.USER_TYPE_PROFILE_CLONE -> Type.CLONE
            UserManager.USER_TYPE_PROFILE_MANAGED -> Type.WORK
            UserManager.USER_TYPE_PROFILE_PRIVATE -> Type.PRIVATE
            "android.os.usertype.full.SYSTEM", "android.os.usertype.system.HEADLESS" -> Type.SYSTEM
            "android.os.usertype.full.SECONDARY" -> Type.SECONDARY
            "android.os.usertype.full.GUEST" -> Type.GUEST
            else -> null
        }
        val flags = when {
            system == true -> Type.SYSTEM
            managed == true -> Type.WORK
            profile == true -> Type.OTHER_PROFILE
            system == false && profile == false -> Type.FULL_USER
            else -> Type.UNKNOWN
        }
        val conflict = (system == true && (managed == true || profile == true)) ||
            (managed == true && profile == false) ||
            (explicit != null && (
                (system != null && system != (explicit == Type.SYSTEM)) ||
                (managed != null && managed != (explicit == Type.WORK)) ||
                (profile != null && profile != (explicit in setOf(Type.CLONE, Type.WORK, Type.PRIVATE)))
            ))
        val basis = when {
            conflict -> Basis.CONFLICT
            explicit != null -> Basis.USER_TYPE
            flags != Type.UNKNOWN -> Basis.USER_FLAGS
            else -> Basis.UNKNOWN
        }
        if (conflict) return Classification(Type.UNKNOWN, basis, null)
        val type = explicit ?: flags
        val work = when (type) {
            Type.WORK -> true
            Type.OTHER_PROFILE, Type.UNKNOWN -> managed
            else -> false
        }
        return Classification(type, basis, work)
    }

    fun findings(user: UserEnvironment): List<Finding> = buildList {
        if (user.type == Type.CLONE && user.basis == Basis.USER_TYPE) {
            add(Finding(
                "virtual.clone_user", CollectorId.C10_VIRTUAL_ENV, Confidence.C, Finding.Category.VIRTUAL_ENV,
                "clone_user", "Android identifies the current profile as an app clone profile.",
                mapOf("type" to user.type.name, "basis" to user.basis.name),
            ))
        }
    }
}
