import { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { useNavigate } from 'react-router-dom'
import Navbar from '../components/Navbar'
import RiskGauge from '../components/RiskGauge'
import ThreatTable from '../components/ThreatTable'
import { ArrowLeft, Download, FileJson, AlertTriangle, FileText, Loader2 } from 'lucide-react'
import axios from 'axios'

function Analysis({ onLogout }) {
  const navigate = useNavigate()
  const [analysisData, setAnalysisData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [pdfLoading, setPdfLoading] = useState(false)

  useEffect(() => {
    const stored = localStorage.getItem('lastAnalysis')
    if (stored) {
      try {
        const data = JSON.parse(stored)
        setAnalysisData(data)
      } catch (e) {
        console.error('Failed to parse analysis data:', e)
      }
    }
    setLoading(false)
  }, [])

  const handleExportJSON = () => {
    if (!analysisData) return
    const blob = new Blob([JSON.stringify(analysisData, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `threat-report-${analysisData.filename}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleDownloadPDF = async () => {
    if (!analysisData) {
      alert('No analysis data available.')
      return
    }
    
    setPdfLoading(true)
    try {
      let response
      
      if (analysisData.scan_id) {
        // Use saved scan endpoint
        console.log('Downloading PDF for scan:', analysisData.scan_id)
        response = await axios.post(`/api/report/pdf/${analysisData.scan_id}`, {}, {
          responseType: 'blob'
        })
      } else {
        // Use direct generation endpoint
        console.log('Generating PDF from current analysis data')
        response = await axios.post('/api/report/pdf/generate', {
          filename: analysisData.filename,
          threats: analysisData.threats || []
        }, {
          responseType: 'blob'
        })
      }
      
      console.log('Response:', response.status, response.headers['content-type'])
      
      // Check if the response is actually a PDF
      const contentType = response.headers['content-type']
      if (contentType && contentType.includes('application/json')) {
        // Error response - convert blob to text and parse
        const text = await response.data.text()
        const error = JSON.parse(text)
        throw new Error(error.detail || 'Failed to generate PDF')
      }
      
      // Create download link
      const blob = new Blob([response.data], { type: 'application/pdf' })
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      const scanSuffix = analysisData.scan_id || Date.now()
      a.href = url
      a.download = `security-report-${analysisData.filename}-${scanSuffix}.pdf`
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)
      
      console.log('PDF download successful')
    } catch (error) {
      console.error('Failed to download PDF:', error)
      alert(error.message || 'Failed to download PDF report. Please try again.')
    } finally {
      setPdfLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950">
        <Navbar onLogout={onLogout} />
        <div className="flex items-center justify-center h-96">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-500"></div>
        </div>
      </div>
    )
  }

  if (!analysisData) {
    return (
      <div className="min-h-screen bg-slate-950">
        <Navbar onLogout={onLogout} />
        <div className="max-w-7xl mx-auto px-4 py-16 text-center">
          <AlertTriangle className="w-16 h-16 text-yellow-500 mx-auto mb-4" />
          <h2 className="text-2xl font-bold text-white mb-2">No Analysis Data</h2>
          <p className="text-gray-400 mb-6">Upload a file to see analysis results</p>
          <button 
            onClick={() => navigate('/dashboard')} 
            className="px-6 py-3 bg-gradient-to-r from-blue-500 to-purple-500 text-white font-semibold rounded-lg hover:from-blue-600 hover:to-purple-600 transition-all"
          >
            Go to Dashboard
          </button>
        </div>
      </div>
    )
  }

  const { filename, summary, overall_risk_score, threats, architecture, secrets_found } = analysisData

  // Calculate stats
  const totalThreats = threats?.length || 0
  const criticalCount = summary?.CRITICAL || 0
  const highCount = summary?.HIGH || 0
  const mediumCount = summary?.MEDIUM || 0
  const lowCount = summary?.LOW || 0

  return (
    <div className="min-h-screen bg-slate-950">
      <Navbar onLogout={onLogout} />
      
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-8"
        >
          <div className="flex items-center gap-4">
            <button
              onClick={() => navigate('/dashboard')}
              className="p-2 hover:bg-white/10 rounded-lg transition-colors"
            >
              <ArrowLeft className="w-5 h-5 text-gray-400" />
            </button>
            <div>
              <h1 className="text-2xl font-bold text-white">Analysis Results</h1>
              <p className="text-gray-400">{filename}</p>
            </div>
          </div>
          
          <div className="flex gap-2">
            <button
              onClick={handleExportJSON}
              className="px-4 py-2 bg-white/10 text-white font-medium rounded-lg hover:bg-white/20 border border-white/10 transition-all flex items-center gap-2"
            >
              <FileJson className="w-4 h-4" />
              Export JSON
            </button>
            <button
              onClick={handleDownloadPDF}
              disabled={pdfLoading}
              className="px-4 py-2 bg-gradient-to-r from-blue-500 to-purple-500 text-white font-medium rounded-lg hover:from-blue-600 hover:to-purple-600 transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {pdfLoading ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <FileText className="w-4 h-4" />
              )}
              {pdfLoading ? 'Generating...' : 'Download PDF'}
            </button>
          </div>
        </motion.div>

        {/* Summary Cards */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
          className="grid grid-cols-2 lg:grid-cols-5 gap-4 mb-8"
        >
          {/* Risk Score */}
          <div className="bg-slate-900/50 border border-white/10 rounded-xl p-6 col-span-2 row-span-2 flex items-center justify-center">
            <RiskGauge score={overall_risk_score || 0} />
          </div>

          {/* Threat Counts */}
          {[
            { label: 'Critical', value: criticalCount, color: 'text-red-500', bg: 'bg-red-500/10' },
            { label: 'High', value: highCount, color: 'text-orange-500', bg: 'bg-orange-500/10' },
            { label: 'Medium', value: mediumCount, color: 'text-yellow-500', bg: 'bg-yellow-500/10' },
            { label: 'Low', value: lowCount, color: 'text-green-500', bg: 'bg-green-500/10' },
          ].map((item, idx) => (
            <motion.div
              key={item.label}
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: 0.2 + idx * 0.05 }}
              className="bg-slate-900/50 border border-white/10 rounded-xl p-4 text-center"
            >
              <p className={`text-3xl font-bold ${item.color}`}>{item.value}</p>
              <p className="text-gray-400 text-sm">{item.label}</p>
            </motion.div>
          ))}
        </motion.div>

        {/* Architecture Stats */}
        {architecture?.statistics && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
            className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8"
          >
            {[
              { label: 'Services', value: architecture.statistics.services || 0 },
              { label: 'Networks', value: architecture.statistics.networks || 0 },
              { label: 'Volumes', value: architecture.statistics.volumes || 0 },
              { label: 'Exposed Services', value: architecture.statistics.exposed_services || 0 },
            ].map((item) => (
              <div key={item.label} className="bg-slate-900/50 border border-white/10 rounded-xl p-4 text-center">
                <p className="text-2xl font-bold text-white">{item.value}</p>
                <p className="text-gray-400 text-sm">{item.label}</p>
              </div>
            ))}
          </motion.div>
        )}

        {/* Threats Table */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.3 }}
          className="mb-8"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-bold text-white">Detected Threats</h2>
            <span className="text-gray-400">{totalThreats} findings</span>
          </div>
          
          {threats && threats.length > 0 ? (
            <ThreatTable threats={threats} />
          ) : (
            <div className="bg-slate-900/50 border border-white/10 rounded-xl p-8 text-center">
              <p className="text-gray-400">No threats detected</p>
            </div>
          )}
        </motion.div>

        {/* Secrets Found */}
        {secrets_found && secrets_found.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.4 }}
            className="mb-8"
          >
            <h2 className="text-xl font-bold text-white mb-4">Secrets Detected</h2>
            <div className="space-y-3">
              {secrets_found.map((secret, idx) => (
                <div
                  key={idx}
                  className="bg-red-500/5 border border-red-500/20 rounded-xl p-4"
                >
                  <div className="flex items-center gap-3 mb-2">
                    <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-medium uppercase">
                      {secret.type}
                    </span>
                    <span className="text-gray-400 text-sm">Line {secret.line_number}</span>
                    <span className="text-gray-400 text-sm">({secret.confidence} confidence)</span>
                  </div>
                  <code className="text-sm text-gray-300">{secret.match}</code>
                </div>
              ))}
            </div>
          </motion.div>
        )}

        {/* Architecture Graph Placeholder */}
        {architecture && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.5 }}
            className="bg-slate-900/50 border border-white/10 rounded-xl p-6"
          >
            <h2 className="text-xl font-bold text-white mb-4">Architecture Overview</h2>
            <div className="grid grid-cols-3 gap-4 text-center">
              <div className="p-4 bg-white/5 rounded-lg">
                <p className="text-2xl font-bold text-blue-400">{architecture.nodes?.filter(n => n.type === 'service').length || 0}</p>
                <p className="text-gray-400 text-sm">Services</p>
              </div>
              <div className="p-4 bg-white/5 rounded-lg">
                <p className="text-2xl font-bold text-purple-400">{architecture.nodes?.filter(n => n.type === 'network').length || 0}</p>
                <p className="text-gray-400 text-sm">Networks</p>
              </div>
              <div className="p-4 bg-white/5 rounded-lg">
                <p className="text-2xl font-bold text-gray-400">{architecture.nodes?.filter(n => n.type === 'volume').length || 0}</p>
                <p className="text-gray-400 text-sm">Volumes</p>
              </div>
            </div>
          </motion.div>
        )}
      </main>
    </div>
  )
}

export default Analysis
