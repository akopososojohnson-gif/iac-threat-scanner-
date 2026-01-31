import { useCallback, useState } from 'react'
import { useDropzone } from 'react-dropzone'
import { motion, AnimatePresence } from 'framer-motion'
import { Upload, File, X, AlertCircle, CheckCircle } from 'lucide-react'
import axios from 'axios'

function FileUpload({ onAnalysisComplete }) {
  const [file, setFile] = useState(null)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [error, setError] = useState(null)
  const [progress, setProgress] = useState(0)

  const onDrop = useCallback((acceptedFiles) => {
    if (acceptedFiles.length > 0) {
      const selectedFile = acceptedFiles[0]
      const validExtensions = ['.yml', '.yaml', '.tf', '.tf.json']
      const hasValidExtension = validExtensions.some(ext => 
        selectedFile.name.toLowerCase().endsWith(ext)
      )
      
      if (hasValidExtension) {
        setFile(selectedFile)
        setError(null)
      } else {
        setError('Please upload a .yml, .yaml, .tf, or .tf.json file')
      }
    }
  }, [])

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      'text/yaml': ['.yml', '.yaml'],
      'application/json': ['.tf.json'],
      'text/plain': ['.tf'],
    },
    multiple: false,
  })

  const handleAnalyze = async () => {
    if (!file) return
    
    setIsAnalyzing(true)
    setProgress(0)
    setError(null)
    
    const formData = new FormData()
    formData.append('file', file)
    
    // Simulate progress
    const progressInterval = setInterval(() => {
      setProgress(prev => Math.min(prev + 10, 90))
    }, 200)
    
    try {
      const response = await axios.post('/api/analyze/upload', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      })
      
      clearInterval(progressInterval)
      setProgress(100)
      
      setTimeout(() => {
        onAnalysisComplete(response.data)
        setIsAnalyzing(false)
        setFile(null)
        setProgress(0)
      }, 500)
      
    } catch (err) {
      clearInterval(progressInterval)
      console.error('Analysis error:', err)
      setError(err.response?.data?.detail || 'Analysis failed. Please try again.')
      setIsAnalyzing(false)
    }
  }

  const clearFile = () => {
    setFile(null)
    setError(null)
  }

  return (
    <div className="space-y-4">
      {/* Dropzone */}
      <motion.div
        {...getRootProps()}
        className={`
          relative border-2 border-dashed rounded-xl p-8 text-center cursor-pointer
          transition-all duration-300
          ${isDragActive 
            ? 'border-blue-500 bg-blue-500/10' 
            : 'border-white/20 hover:border-white/40 hover:bg-white/5'
          }
          ${file ? 'border-green-500/50 bg-green-500/5' : ''}
        `}
        whileHover={{ scale: 1.01 }}
        whileTap={{ scale: 0.99 }}
      >
        <input {...getInputProps()} />
        
        <AnimatePresence mode="wait">
          {file ? (
            <motion.div
              key="file"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="flex items-center justify-center gap-4"
            >
              <div className="w-12 h-12 rounded-xl bg-green-500/20 flex items-center justify-center">
                <File className="w-6 h-6 text-green-400" />
              </div>
              <div className="text-left">
                <p className="text-white font-medium">{file.name}</p>
                <p className="text-gray-400 text-sm">{(file.size / 1024).toFixed(1)} KB</p>
              </div>
              <button
                onClick={(e) => {
                  e.stopPropagation()
                  clearFile()
                }}
                className="p-2 hover:bg-white/10 rounded-lg transition-colors"
              >
                <X className="w-5 h-5 text-gray-400" />
              </button>
            </motion.div>
          ) : (
            <motion.div
              key="upload"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
            >
              <div className="w-16 h-16 rounded-2xl bg-white/5 flex items-center justify-center mx-auto mb-4">
                <Upload className="w-8 h-8 text-blue-400" />
              </div>
              <p className="text-white font-medium mb-1">
                {isDragActive ? 'Drop your file here' : 'Upload IaC Configuration'}
              </p>
              <p className="text-gray-400 text-sm">
                Docker Compose, Kubernetes, Terraform, Ansible
              </p>
              <p className="text-gray-500 text-xs mt-2">
                Supports .yml, .yaml, .tf, .tf.json
              </p>
            </motion.div>
          )}
        </AnimatePresence>
      </motion.div>

      {/* Error */}
      <AnimatePresence>
        {error && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            className="flex items-center gap-2 p-4 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400"
          >
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
            <p className="text-sm">{error}</p>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Analyze Button */}
      {file && !isAnalyzing && (
        <motion.button
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          onClick={handleAnalyze}
          className="w-full px-6 py-3 bg-gradient-to-r from-blue-500 to-purple-500 text-white font-semibold rounded-lg hover:from-blue-600 hover:to-purple-600 transform hover:scale-[1.02] active:scale-[0.98] transition-all duration-200 shadow-lg shadow-blue-500/25"
          whileHover={{ scale: 1.02 }}
          whileTap={{ scale: 0.98 }}
        >
          Analyze Configuration
        </motion.button>
      )}

      {/* Progress */}
      {isAnalyzing && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          className="space-y-3"
        >
          <div className="flex items-center justify-between text-sm">
            <span className="text-gray-400">Analyzing...</span>
            <span className="text-blue-400">{progress}%</span>
          </div>
          <div className="h-2 bg-white/10 rounded-full overflow-hidden">
            <motion.div
              className="h-full bg-gradient-to-r from-blue-500 to-purple-500"
              initial={{ width: 0 }}
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.3 }}
            />
          </div>
          <div className="flex items-center gap-2 text-sm text-gray-400">
            <motion.div
              className="w-4 h-4 border-2 border-blue-500/30 border-t-blue-500 rounded-full"
              animate={{ rotate: 360 }}
              transition={{ duration: 1, repeat: Infinity, ease: "linear" }}
            />
            <span>Scanning for security threats...</span>
          </div>
        </motion.div>
      )}
    </div>
  )
}

export default FileUpload
