---
hide:
  - toc
---

# Projects

<div class="projects-intro" data-animate>
  Here are some of the technical projects I've worked on, ranging from cybersecurity tools to AI/ML experiments.
</div>

<div class="writeup-grid projects-grid">

  <div class="writeup-card">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Genetic Neural Network Architecture Optimization</h3>
      </div>
      <p class="card-description">
        Published peer-reviewed research in the National High School Journal of Science (NHSJS). A hybrid evolutionary + Bayesian optimization framework that evolves neural network architectures using genetic algorithms and fine-tunes with Bayesian optimization, achieving higher validation accuracy than manual tuning, random search, or standalone BO on MNIST.
      </p>
      <div class="card-tags">
        <span class="tag">Research</span>
        <span class="tag">Machine Learning</span>
        <span class="tag">Neural Architecture Search</span>
      </div>
      <div class="card-actions">
        <a href="https://nhsjs.com/2026/genetic-neural-network-architecture-optimization-a-hybrid-evolutionary-and-bayesian-approach/" class="btn btn--primary" target="_blank" rel="noopener noreferrer">Read Paper</a>
        <a href="https://github.com/spyduck007/gnn" class="btn btn--ghost" target="_blank" rel="noopener noreferrer">View Code</a>
      </div>
    </div>
  </div>

  <a href="https://github.com/spyduck007/DeviceFileTransfer" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Secure File Transfer Tool</h3>
      </div>
      <p class="card-description">
        A Python-based secure file transfer tool using a custom Secure Chunked Transfer (SCA) protocol that encrypts, chunks, shuffles, and verifies files with ChaCha20-Poly1305 and SHA-256 to protect confidentiality and resist traffic analysis during network transmission.
      </p>
      <div class="card-tags">
        <span class="tag">Python</span>
        <span class="tag">Cryptography</span>
        <span class="tag">Networking</span>
      </div>
    </div>
  </a>

  <a href="https://github.com/spyduck007/AdversarialAIDefense" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Adversarial AI Defense</h3>
      </div>
      <p class="card-description">
        An end-to-end adversarial machine learning pipeline in Python that trains a CNN on MNIST, generates adversarial examples using FGSM and PGD attacks, and implements a statistical anomaly detector to identify and mitigate adversarial inputs, illustrating core concepts in AI security and model robustness.
      </p>
      <div class="card-tags">
        <span class="tag">Machine Learning</span>
        <span class="tag">AI Security</span>
      </div>
    </div>
  </a>

  <a href="https://github.com/spyduck007/LogAnalyzer" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Log Analyzer</h3>
      </div>
      <p class="card-description">
        A lightweight Python-based intrusion detection framework that parses Zeek system logs, normalizes events, and applies time-windowed behavioral rules to detect SSH brute force, web scanning, and other malicious activity patterns for offline security analysis.
      </p>
      <div class="card-tags">
        <span class="tag">Python</span>
        <span class="tag">Log Analysis</span>
      </div>
    </div>
  </a>

  <a href="https://github.com/spyduck007/NetFlowAttackSequencer" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">NetFlow Attack Sequencer</h3>
      </div>
      <p class="card-description">
        An automated Python-based event correlation engine that ingests NetFlow network flow data to build a temporal-similarity graph and extract sequences of related events, helping reveal potential multi-stage attack chains hidden within large volumes of traffic.
      </p>
      <div class="card-tags">
        <span class="tag">Networking</span>
        <span class="tag">Log Analysis</span>
        <span class="tag">Algorithms</span>
      </div>
    </div>
  </a>

  <div class="writeup-card">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Understanding Deep Learning for Vulnerability Detection</h3>
      </div>
      <p class="card-description">
        Replicated and evaluated a state-of-the-art deep learning vulnerability detection approach by implementing behavior graph extraction and CodeBERT-based embeddings to demonstrate that incorporating inter-function semantic relationships improves recall and overall performance on real C code datasets.
      </p>
      <div class="card-tags">
        <span class="tag">Vulnerability Detection</span>
        <span class="tag">Deep Learning</span>
        <span class="tag">Research</span>
      </div>
      <div class="card-actions">
        <a href="https://doi.org/10.13021/jssr2025.5364" class="btn btn--primary" target="_blank" rel="noopener noreferrer">Read Abstract</a>
        <a href="https://github.com/spyduck007/VulBG" class="btn btn--ghost" target="_blank" rel="noopener noreferrer">View Code</a>
      </div>
    </div>
  </div>

  <a href="https://github.com/spyduck007/deepseek-api" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">DeepSeek API</h3>
      </div>
      <p class="card-description">
        A lean, OpenAI-compatible FastAPI wrapper around DeepSeek web chat. Supports chat completions, model listing, streaming SSE responses, reasoning output through a DeepSeek Pro model, optional web search, custom API-key authentication, and Docker Compose deployment.
      </p>
      <div class="card-tags">
        <span class="tag">Python</span>
        <span class="tag">FastAPI</span>
        <span class="tag">OpenAI-Compatible API</span>
      </div>
    </div>
  </a>

  <a href="https://github.com/spyduck007/agent-mcp" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">Agent MCP</h3>
      </div>
      <p class="card-description">
        A containerized FastMCP server that gives coding agents a controlled workspace toolkit over streamable HTTP. Provides project introspection, file operations, shell commands, Git workflows, browser automation, snapshots, package management, and environment diagnostics.
      </p>
      <div class="card-tags">
        <span class="tag">Python</span>
        <span class="tag">MCP</span>
        <span class="tag">Developer Tools</span>
      </div>
    </div>
  </a>

  <a href="https://github.com/spyduck007/spyduck007/blob/main/ScavSite.md" class="writeup-card" target="_blank" rel="noopener noreferrer">
    <div class="card-content">
      <div class="card-header">
        <h3 class="card-title">ScavSite</h3>
      </div>
      <p class="card-description">
        A Django-based scavenger hunt platform for school competitions. Includes Ion OAuth login, class-year teams, challenge solving, live leaderboards, admin challenge management, analytics, rate limiting, and Discord webhooks for first-blood notifications.
      </p>
      <div class="card-tags">
        <span class="tag">Django</span>
        <span class="tag">Competition Platform</span>
        <span class="tag">OAuth</span>
      </div>
    </div>
  </a>

</div>
