/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.parser;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tika.detect.Detector;
import org.apache.tika.exception.TikaException;
import org.apache.tika.extractor.EmbeddedDocumentExtractor;
import org.apache.tika.extractor.ParsingEmbeddedDocumentExtractor;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.sax.BasicContentHandlerFactory;
import org.apache.tika.sax.XHTMLContentHandler;
import org.junit.Test;
import org.xml.sax.ContentHandler;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Tests that the {@link RecursiveParserWrapper} limits the nesting depth
 * of embedded documents, so that a document that contains itself
 * (a "quine", like a gzip or zip file that decompresses to itself) can not
 * cause a {@link StackOverflowError} (CVE-2019-10094).
 * <p>
 * The documents are synthetic: a container is a tiny spec that the test
 * parser expands to its embedded documents, which mimics a package or
 * compressor parser without needing tika-parsers.
 * <ul>
 * <li><code>quine</code>: embeds an identical copy of itself</li>
 * <li><code>quines n</code>: embeds <code>n</code> quines</li>
 * <li><code>nested levels fanout</code>: a finite tree of embedded documents,
 * <code>levels</code> deep with <code>fanout</code> children per container</li>
 * </ul>
 */
public class RecursiveParserWrapperMaxDepthTest {

    //same as the limit in RecursiveParserWrapper
    private static final int MAX_DEPTH = 100;

    private static final String MAX_DEPTH_MESSAGE = "Max embedded depth reached";

    private static final MediaType CONTAINER = MediaType.application("x-tika-test-quine");

    @Test
    public void testQuineDoesNotOverflowStack() throws Exception {
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("quine"), new DefaultHandler(), containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        //the container plus one embedded document per level up to the max depth
        assertEquals(MAX_DEPTH + 1, list.size());
        //the document at the max depth is not parsed
        assertEquals(MAX_DEPTH, parser.invocations.get());
    }

    @Test
    public void testMaxDepthRecordedAsEmbeddedException() throws Exception {
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("quine"), new DefaultHandler(), containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertNull(list.get(0).get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        int exceptions = 0;
        for (Metadata m : list) {
            String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
            String path = m.get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH);
            if (trace == null) {
                continue;
            }
            exceptions++;
            assertTrue(trace, trace.contains(MAX_DEPTH_MESSAGE + ": " + MAX_DEPTH));
            assertNotNull(path);
            assertEquals(path, MAX_DEPTH, depthOf(path));
        }
        assertEquals(1, exceptions);
    }

    @Test
    public void testQuineWithoutCatchingEmbeddedExceptions() throws Exception {
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, false);

        try {
            wrapper.parse(stream("quine"), new DefaultHandler(), containerMetadata(), new ParseContext());
        } catch (SAXException e) {
            assertMaxDepth(e);
        } catch (TikaException e) {
            assertMaxDepth(e);
        }
        assertTrue("documents: " + wrapper.getMetadata().size(),
                wrapper.getMetadata().size() <= MAX_DEPTH + 1);
        assertTrue("invocations: " + parser.invocations.get(),
                parser.invocations.get() <= MAX_DEPTH);
    }

    @Test
    public void testNestingBelowMaxDepth() throws Exception {
        int levels = MAX_DEPTH - 1;
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("nested " + levels + " 1"), new DefaultHandler(),
                containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(levels + 1, list.size());
        assertEquals(levels + 1, parser.invocations.get());
        for (Metadata m : list) {
            assertNull(m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        }
    }

    @Test
    public void testNestingBeyondMaxDepth() throws Exception {
        int levels = MAX_DEPTH + 50;
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("nested " + levels + " 1"), new DefaultHandler(),
                containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(MAX_DEPTH + 1, list.size());
        assertEquals(MAX_DEPTH, parser.invocations.get());
        for (Metadata m : list) {
            String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
            String path = m.get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH);
            if (path != null && depthOf(path) == MAX_DEPTH) {
                assertNotNull(trace);
                assertTrue(trace, trace.contains(MAX_DEPTH_MESSAGE));
            } else {
                assertNull(trace);
            }
        }
    }

    @Test
    public void testFanoutIsNotDepth() throws Exception {
        //many embedded documents at the same level are not nested
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("nested 1 " + (3 * MAX_DEPTH)), new DefaultHandler(),
                containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(3 * MAX_DEPTH + 1, list.size());
        for (Metadata m : list) {
            assertNull(m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        }

        //nor are the embedded documents of a tree counted as levels
        parser = new TestParser();
        wrapper = newWrapper(parser, true);
        wrapper.parse(stream("nested 2 15"), new DefaultHandler(),
                containerMetadata(), new ParseContext());
        list = wrapper.getMetadata();
        assertEquals(1 + 15 + 15 * 15, list.size());
        for (Metadata m : list) {
            assertNull(m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        }
    }

    @Test
    public void testDepthRestoredAfterMaxDepth() throws Exception {
        //each quine must hit the limit at the same depth: the depth
        //is restored when an embedded document at the max depth is skipped
        int quines = 3;
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);

        wrapper.parse(stream("quines " + quines), new DefaultHandler(),
                containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(1 + quines * MAX_DEPTH, list.size());
        int exceptions = 0;
        for (Metadata m : list) {
            String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
            if (trace != null) {
                exceptions++;
                assertTrue(trace, trace.contains(MAX_DEPTH_MESSAGE + ": " + MAX_DEPTH));
                assertEquals(MAX_DEPTH,
                        depthOf(m.get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH)));
            }
        }
        assertEquals(quines, exceptions);
    }

    @Test
    public void testWrapperReuse() throws Exception {
        TestParser parser = new TestParser();
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        for (int i = 0; i < 3; i++) {
            wrapper.parse(stream("quine"), new DefaultHandler(),
                    containerMetadata(), new ParseContext());
            List<Metadata> list = wrapper.getMetadata();
            assertEquals("parse " + i, MAX_DEPTH + 1, list.size());
            int exceptions = 0;
            for (Metadata m : list) {
                String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
                if (trace != null) {
                    exceptions++;
                    assertTrue(trace, trace.contains(MAX_DEPTH_MESSAGE + ": " + MAX_DEPTH));
                }
            }
            assertEquals("parse " + i, 1, exceptions);
            wrapper.reset();
        }
        assertEquals(3 * MAX_DEPTH, parser.invocations.get());
    }

    private static RecursiveParserWrapper newWrapper(TestParser parser,
                                                     boolean catchEmbeddedExceptions) {
        return new RecursiveParserWrapper(
                new AutoDetectParser(new TestDetector(), parser),
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.TEXT, -1),
                catchEmbeddedExceptions);
    }

    private static Metadata containerMetadata() {
        Metadata metadata = new Metadata();
        metadata.set(Metadata.RESOURCE_NAME_KEY, "quine");
        return metadata;
    }

    private static InputStream stream(String spec) {
        return new ByteArrayInputStream((spec + "\n").getBytes(US_ASCII));
    }

    private static int depthOf(String embeddedResourcePath) {
        int depth = 0;
        for (int i = 0; i < embeddedResourcePath.length(); i++) {
            if (embeddedResourcePath.charAt(i) == '/') {
                depth++;
            }
        }
        return depth;
    }

    private static void assertMaxDepth(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t.getMessage() != null && t.getMessage().contains(MAX_DEPTH_MESSAGE)) {
                return;
            }
        }
        throw new AssertionError("not a max depth exception: " + e);
    }

    private static class TestDetector implements Detector {
        private static final long serialVersionUID = 1L;

        @Override
        public MediaType detect(InputStream input, Metadata metadata) {
            return CONTAINER;
        }
    }

    /**
     * Expands the container spec to its embedded documents, like a
     * package or compressor parser.
     */
    private static class TestParser extends AbstractParser {
        private static final long serialVersionUID = 1L;

        private final AtomicInteger invocations = new AtomicInteger();

        @Override
        public Set<MediaType> getSupportedTypes(ParseContext context) {
            return Collections.singleton(CONTAINER);
        }

        @Override
        public void parse(InputStream stream, ContentHandler handler,
                          Metadata metadata, ParseContext context)
                throws IOException, SAXException, TikaException {
            invocations.incrementAndGet();
            byte[] bytes = readAll(stream);
            String spec = new String(bytes, US_ASCII);
            String[] tokens = spec.substring(0, spec.indexOf('\n')).split(" ");

            EmbeddedDocumentExtractor extractor = context.get(EmbeddedDocumentExtractor.class);
            if (extractor == null) {
                extractor = new ParsingEmbeddedDocumentExtractor(context);
            }
            XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
            xhtml.startDocument();
            xhtml.element("p", tokens[0]);
            if ("quine".equals(tokens[0])) {
                //a document that contains an identical copy of itself
                embed(extractor, xhtml, "quine", bytes);
            } else if ("quines".equals(tokens[0])) {
                int n = Integer.parseInt(tokens[1]);
                for (int i = 0; i < n; i++) {
                    embed(extractor, xhtml, "quine", "quine\n".getBytes(US_ASCII));
                }
            } else if ("nested".equals(tokens[0])) {
                int levels = Integer.parseInt(tokens[1]);
                int fanout = Integer.parseInt(tokens[2]);
                if (levels > 0) {
                    byte[] child = ("nested " + (levels - 1) + " " + fanout + "\n").getBytes(US_ASCII);
                    for (int i = 0; i < fanout; i++) {
                        embed(extractor, xhtml, "nested-" + i, child);
                    }
                }
            }
            xhtml.endDocument();
        }

        private static void embed(EmbeddedDocumentExtractor extractor, XHTMLContentHandler xhtml,
                                  String name, byte[] bytes) throws IOException, SAXException {
            Metadata entryMetadata = new Metadata();
            entryMetadata.set(Metadata.RESOURCE_NAME_KEY, name);
            if (extractor.shouldParseEmbedded(entryMetadata)) {
                extractor.parseEmbedded(new ByteArrayInputStream(bytes), xhtml, entryMetadata, true);
            }
        }

        private static byte[] readAll(InputStream stream) throws IOException {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = stream.read(buffer)) != -1) {
                bytes.write(buffer, 0, n);
            }
            return bytes.toByteArray();
        }
    }
}
