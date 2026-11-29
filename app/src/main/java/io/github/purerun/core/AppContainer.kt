package io.github.purerun.core

import android.content.Context

object AppContainer {
    @Volatile
    private var instance: RuleRepository? = null

    val repository: RuleRepository
        get() = instance ?: error("AppContainer.init(context) must be called before accessing repository")

    @Synchronized
    fun init(context: Context) {
        if (instance == null) {
            instance = RuleRepository(context.applicationContext)
        }
    }
}
