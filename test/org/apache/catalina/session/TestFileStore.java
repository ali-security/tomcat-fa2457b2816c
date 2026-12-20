/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.session;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

/**
 * Checks that session IDs cannot be used to read or delete persistence files
 * outside of the configured storage directory (CVE-2020-9484), including a
 * sibling directory whose name shares the storage directory's prefix
 * (CVE-2021-25329).
 */
public class TestFileStore {

    private File baseDir;
    private File storeDir;
    private File outsideFile;
    private File siblingFile;
    private FileStore fileStore;

    @Before
    public void setUp() throws Exception {
        baseDir = new File(System.getProperty("java.io.tmpdir"),
                "TestFileStore-" + System.nanoTime());
        storeDir = new File(baseDir, "store");
        Assert.assertTrue(storeDir.mkdirs());

        // A "session" file that lives outside of the storage directory
        outsideFile = new File(baseDir, "evil" + ".session");
        try (FileOutputStream fos = new FileOutputStream(outsideFile)) {
            fos.write("not a serialized session".getBytes("ISO-8859-1"));
        }

        // A "session" file in a sibling directory sharing the store's prefix
        File siblingDir = new File(baseDir, "store-evil");
        Assert.assertTrue(siblingDir.mkdirs());
        siblingFile = new File(siblingDir, "evil" + ".session");
        try (FileOutputStream fos = new FileOutputStream(siblingFile)) {
            fos.write("not a serialized session".getBytes("ISO-8859-1"));
        }

        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);

        PersistentManager manager = new PersistentManager();
        manager.setContext(context);

        fileStore = new FileStore();
        fileStore.setDirectory(storeDir.getAbsolutePath());
        fileStore.setManager(manager);
        manager.setStore(fileStore);
    }

    @After
    public void tearDown() {
        delete(baseDir);
    }

    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        Session session = fileStore.load(".." + File.separator + "evil");
        Assert.assertNull(session);
    }

    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        fileStore.remove(".." + File.separator + "evil");
        Assert.assertTrue(outsideFile.exists());
    }

    @Test
    public void testLoadSiblingPrefixDirectory() throws Exception {
        Session session = fileStore.load(".." + File.separator + "store-evil" +
                File.separator + "evil");
        Assert.assertNull(session);
    }

    @Test
    public void testRemoveSiblingPrefixDirectory() throws Exception {
        fileStore.remove(".." + File.separator + "store-evil" + File.separator + "evil");
        Assert.assertTrue(siblingFile.exists());
    }

    @Test
    public void testRemoveInsideStorageDirectory() throws Exception {
        File inside = new File(storeDir, "valid.session");
        Assert.assertTrue(inside.createNewFile());
        fileStore.remove("valid");
        Assert.assertFalse(inside.exists());
    }

    @Test
    public void testSymbolicLinkReplacedAfterCheck() throws Exception {
        File targetFile = new File(storeDir, "target" + ".session");
        Assert.assertTrue(targetFile.createNewFile());
        Path link = new File(storeDir, "link" + ".session").toPath();
        Files.createSymbolicLink(link, targetFile.toPath());

        Method fileMethod = FileStore.class.getDeclaredMethod("file", String.class);
        fileMethod.setAccessible(true);
        File checked = (File) fileMethod.invoke(fileStore, "link");
        Assert.assertNotNull(checked);

        Files.delete(link);
        Files.createSymbolicLink(link, outsideFile.toPath());

        long outsideLength = outsideFile.length();
        try (FileOutputStream fos = new FileOutputStream(checked.getAbsolutePath())) {
            fos.write("session".getBytes("ISO-8859-1"));
        }

        Assert.assertEquals(outsideLength, outsideFile.length());
        Assert.assertTrue(targetFile.length() > 0);
    }

    private static void delete(File f) {
        if (f == null) {
            return;
        }
        File[] children = f.listFiles();
        if (children != null) {
            for (File child : children) {
                delete(child);
            }
        }
        if (!f.delete() && f.exists()) {
            // Best effort clean-up only
            new IOException("Unable to delete " + f).printStackTrace();
        }
    }
}
