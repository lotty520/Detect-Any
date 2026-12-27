package com.detectany.core.nativeplatform.views

import android.content.Context
import android.content.pm.LauncherApps
import android.os.Build
import android.os.Process
import android.os.UserManager

/** Current profile only. Do not enumerate installations or serialize handles. */
object ProfileView {
    enum class Type { SYSTEM, SECONDARY, GUEST, FULL_USER, WORK, CLONE, PRIVATE, OTHER_PROFILE, UNKNOWN }
    enum class Basis { USER_TYPE, USER_FLAGS, CONFLICT, UNKNOWN }
    class Classification(val type: Type, val basis: Basis, val managed: Boolean?)
    class Current(val system: Boolean?, val managed: Boolean?, val profile: Boolean?,
                  val typeName: String?, val visible: Int?)

    fun read(context: Context): Current {
        val self = Process.myUserHandle()
        val users = observe { context.getSystemService(UserManager::class.java) }
        val launcher = if (Build.VERSION.SDK_INT >= 35) observe {
            context.getSystemService(LauncherApps::class.java)
        } else null
        return Current(
            system = observe { users?.isSystemUser },
            managed = if (Build.VERSION.SDK_INT >= 30) observe { users?.isManagedProfile } else null,
            profile = if (Build.VERSION.SDK_INT >= 33) observe { users?.isProfile } else null,
            typeName = if (Build.VERSION.SDK_INT >= 35) observe {
                launcher?.getLauncherUserInfo(self)?.userType
            } else null,
            visible = observe { users?.userProfiles?.toSet()?.takeIf { self in it }?.size },
        )
    }

    private inline fun <T> observe(read: () -> T?): T? = try {
        read()
    } catch (_: RuntimeException) {
        null
    }

    fun classify(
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
}
