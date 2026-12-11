# LangChain integration listing

The text for the integration listing issue on `langchain-ai/docs` (template "Integration listing"). LangChain lists
packages that live in their own repository. It takes middleware and tools.

**Package:** `langchain-milliframe` on PyPI

**Repository:** https://github.com/milliframe/sdks/tree/main/integrations/langchain

**Kinds:** Middleware, Tools

**One line:** Runs each tool result through Milliframe before the model reads it, and checks PDFs and Office files for hidden text and injected prompts.

**Description:**

When an agent calls a tool that fetches a web page or reads another server's output, the model reads the whole result, including an HTML comment or Unicode tag characters that show up as nothing on screen. `MilliframePayloadMiddleware` takes those stretches out of each tool result before the model reads it, and adds no text of its own. A quarantined result is withheld. `MilliframeToolkit` gives an agent four tools: a PDF check, an Office and email check, a payload sanitizer and a PDF redactor. Each answer carries a custody digest that the client recomputes. The checks run on the user's own Milliframe server, which can run with no network, or on the Milliframe Cloud API.

**Install:** `pip install "langchain-milliframe[agents]"`

**Docs link:** https://github.com/milliframe/sdks/tree/main/integrations/langchain?ref=lc_docs
