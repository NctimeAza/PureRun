package io.github.purerun

import android.app.Application
import io.github.purerun.core.AppContainer

/** 应用入口，负责初始化全局规则与状态容器。 */
class PureRunApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppContainer.init(this)
    }
}
