"""LlamaIndex "Starter Tutorial (Using Local LLMs)", built as the page prints it.

Page: https://developers.llamaindex.ai/python/framework/getting_started/starter_example_local/
(read 2026-11-29; the saved copy is not published).
Install steps of the page and of the installation guide it points to:
`pip install llama-index` and `pip install llama-index-llms-ollama llama-index-embeddings-huggingface`,
plus Ollama with `ollama pull llama3.1`. The code below is the page's "Adding RAG Capabilities"
listing followed by its "Storing the RAG Index" step (`index.storage_context.persist("storage")`).

Differences from the page, all of them listed here:
  (a) the `data` folder holds the synthetic clinic notes, one text file per note (the page
      downloads one essay);
  (b) the question put to the agent is passed in by the run script (the page asks about the
      essay's author); the tool's docstring is left exactly as printed on the page;
  (c) the agent's answer is written to agent_response.txt, and a failure of the agent step is
      recorded instead of stopping the script, so the store is still persisted as the page shows;
  (d) kit_meta.json records the package versions.

Run by reports/findings/src/kit_run.py inside the kit's own environment, with the run
folder as working directory. No real personal data: the notes are generated.
"""
import json
import sys
from importlib.metadata import version

question = sys.argv[1]

from llama_index.core import VectorStoreIndex, SimpleDirectoryReader, Settings
from llama_index.core.agent.workflow import AgentWorkflow
from llama_index.llms.ollama import Ollama
from llama_index.embeddings.huggingface import HuggingFaceEmbedding
import asyncio
import os

# Settings control global defaults
Settings.embed_model = HuggingFaceEmbedding(model_name="BAAI/bge-base-en-v1.5")
Settings.llm = Ollama(
    model="llama3.1",
    request_timeout=360.0,
    # Manually set the context window to limit memory usage
    context_window=8000,
)

# Create a RAG tool using LlamaIndex
documents = SimpleDirectoryReader("data").load_data()
index = VectorStoreIndex.from_documents(
    documents,
    # we can optionally override the embed_model here
    # embed_model=Settings.embed_model,
)
query_engine = index.as_query_engine(
    # we can optionally override the llm here
    # llm=Settings.llm,
)


def multiply(a: float, b: float) -> float:
    """Useful for multiplying two numbers."""
    return a * b


async def search_documents(query: str) -> str:
    """Useful for answering natural language questions about an personal essay written by Paul Graham."""
    response = await query_engine.aquery(query)
    return str(response)


# Create an enhanced workflow with both tools
agent = AgentWorkflow.from_tools_or_functions(
    [multiply, search_documents],
    llm=Settings.llm,
    system_prompt="""You are a helpful assistant that can perform calculations
    and search through documents to answer questions.""",
)


# Now we can ask questions about the documents or do calculations
async def main():
    response = await agent.run(question)
    print(response)
    return str(response)


# Run the agent
if __name__ == "__main__":
    meta = {"question": question, "agent_error": None,
            "versions": {"python": sys.version.split()[0]}}
    for pkg in ("llama-index", "llama-index-core", "llama-index-llms-ollama",
                "llama-index-embeddings-huggingface", "sentence-transformers", "torch", "transformers"):
        try:
            meta["versions"][pkg] = version(pkg)
        except Exception:
            meta["versions"][pkg] = None
    try:
        answer = asyncio.run(main())
        open("agent_response.txt", "w", encoding="utf-8").write(answer)
    except Exception as exc:  # difference (c)
        meta["agent_error"] = f"{type(exc).__name__}: {exc}"[:500]

    # Storing the RAG Index
    # Save the index
    index.storage_context.persist("storage")

    json.dump(meta, open("kit_meta.json", "w", encoding="utf-8"))
