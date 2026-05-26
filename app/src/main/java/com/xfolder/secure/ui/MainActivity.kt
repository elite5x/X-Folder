package com.xfolder.secure.ui

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.xfolder.secure.databinding.ActivityMainBinding

/**
 * MainActivity
 * 
 * Ana arayüz ekranı (Gölge mod: launcher ikonu olmadan çalışır)
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
    }
}
