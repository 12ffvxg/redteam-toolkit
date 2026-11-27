package com.ollie.redteam.ui.scanner

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.ollie.redteam.databinding.FragmentScannerBinding
import com.ollie.redteam.network.NetworkModule
import com.ollie.redteam.network.ScanTarget
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

class ScannerFragment : Fragment() {
    private var _binding: FragmentScannerBinding? = null
    private val binding get() = _binding!!
    private val networkModule by lazy { NetworkModule.getInstance(requireContext()) }
    private val results = ConcurrentHashMap<String, com.ollie.redteam.network.HostResult>()
    private val adapter by lazy { ScannerAdapter(results) }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentScannerBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.recyclerView.layoutManager = LinearLayoutManager(requireContext())
        binding.recyclerView.adapter = adapter

        binding.btnStartScan.setOnClickListener { startScan() }
        binding.btnStopScan.setOnClickListener { networkModule.cancel(); updateUi() }

        setupPortSpinner()
        updateUi()
    }

    private fun setupPortSpinner() {
        val ports = arrayOf(
            "Quick (Top 20)",
            "Full (1-65535)",
            "Web (80,443,8080,8443)",
            "Database (3306,5432,1433,27017,6379)",
            "Custom"
        )
        binding.spinnerPorts.adapter = ArrayAdapter(requireContext(), android.R.layout.simple_spinner_item, ports).also {
            it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
    }

    private fun startScan() {
        val target = binding.etTarget.text.toString().trim()
        if (target.isBlank()) {
            Toast.makeText(requireContext(), "Enter target CIDR (e.g., 192.168.1.0/24)", Toast.LENGTH_SHORT).show()
            return
        }

        val ports = when (binding.spinnerPorts.selectedItemPosition) {
            0 -> listOf(21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017)
            1 -> (1..65535).toList()
            2 -> listOf(80, 443, 8080, 8443)
            3 -> listOf(3306, 5432, 1433, 27017, 6379)
            else -> parseCustomPorts(binding.etCustomPorts.text.toString())
        }

        val scanTarget = ScanTarget(
            cidr = target,
            ports = ports,
            timeoutMs = binding.etTimeout.text.toString().toIntOrNull() ?: 2000,
            maxConcurrent = binding.etConcurrency.text.toString().toIntOrNull() ?: 100,
            synScan = binding.swSynScan.isChecked,
            udpScan = binding.swUdpScan.isChecked,
            serviceDetect = binding.swServiceDetect.isChecked,
            osFingerprint = binding.swOsFingerprint.isChecked,
            bannerGrab = binding.swBannerGrab.isChecked
        )

        results.clear()
        adapter.notifyDataSetChanged()

        binding.progressBar.isVisible = true
        binding.tvProgress.text = "Starting scan..."
        binding.btnStartScan.isEnabled = false
        binding.btnStopScan.isEnabled = true

        lifecycleScope.launch {
            networkModule.scan(scanTarget,
                onProgress = { progress ->
                    binding.tvProgress.text = String.format("%.1f%% - %s", progress.percent, progress.currentTarget)
                    binding.progressBar.progress = progress.percent.toInt()
                },
                onHost = { host ->
                    results[host.ip] = host
                    adapter.notifyItemInserted(results.size - 1)
                },
                onComplete = { hosts ->
                    binding.progressBar.isVisible = false
                    binding.btnStartScan.isEnabled = true
                    binding.btnStopScan.isEnabled = false
                    binding.tvProgress.text = "Scan complete: ${hosts.size} hosts, ${hosts.sumOf { it.ports.count { it.open } }} open ports"
                }
            )
        }
    }

    private fun parseCustomPorts(input: String): List<Int> {
        return input.split(",").map { it.trim() }.filter { it.isNotBlank() }.mapNotNull { it.toIntOrNull() }
    }

    private fun updateUi() {
        binding.btnStartScan.isEnabled = !networkModule.isScanning()
        binding.btnStopScan.isEnabled = networkModule.isScanning()
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

class ScannerAdapter(private val results: ConcurrentHashMap<String, com.ollie.redteam.network.HostResult>) :
    androidx.recyclerview.widget.RecyclerView.Adapter<ScannerAdapter.ViewHolder>() {

    private val items = results.values.toList()

    override fun onCreateViewHolder(parent: android.view.ViewGroup, viewType: Int): ViewHolder {
        val view = android.view.LayoutInflater.from(parent.context)
            .inflate(android.R.layout.simple_list_item_2, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val host = items[position]
        holder.itemView.text1.text = "${host.ip} ${if (host.hostname.isNotBlank()) "($host.hostname)" else ""} - ${if (host.up) "UP" else "DOWN"}"
        holder.itemView.text2.text = "Ports: ${host.ports.count { it.open }} open | OS: ${host.osGuess.ifBlank { "Unknown" }} | RTT: ${host.rttMs}ms"
    }

    override fun getItemCount(): Int = items.size

    class ViewHolder(view: android.view.View) : androidx.recyclerview.widget.RecyclerView.ViewHolder(view)
}