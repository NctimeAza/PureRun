package io.github.purerun

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import io.github.purerun.ui.PureRunMainScreen
import io.github.purerun.ui.theme.PureRunTheme

/** 主界面 Activity，承载三栏 Compose 导航页。 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            PureRunTheme {
                PureRunMainScreen()
            }
        }
    }
}
